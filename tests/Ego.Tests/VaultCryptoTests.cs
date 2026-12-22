using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Spoke.Ego.Core;

namespace Spoke.Ego.Tests;

public sealed class VaultCryptoTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ego-tests-" + Guid.NewGuid().ToString("N"));

    public VaultCryptoTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void RoundTrip_WithRealDpapi_AndLargePayloadExceedingCredManLimit()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath, new DpapiMasterKeyProtector());

        // > 2560 bytes (Windows Credential Manager's CRED_MAX_CREDENTIAL_BLOB_SIZE limit)
        string largeSecret = new string('K', 8192);
        byte[] bytes = Encoding.UTF8.GetBytes(largeSecret);

        SecretMetadata meta = vault.Set("ssh/id_ed25519", "SSH Key", bytes, "utf8", "spoke-quadrum", "work");
        Assert.Equal(1, meta.Version);
        Assert.Equal("ssh", meta.Namespace);

        // Reload from disk to prove persistence + DPAPI unprotect
        var reloaded = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        (SecretMetadata readMeta, byte[] plaintext) = reloaded.Get("ssh/id_ed25519");

        Assert.Equal("SSH Key", readMeta.Label);
        Assert.Equal(largeSecret, Encoding.UTF8.GetString(plaintext));

        // Verify raw file on disk does not contain plaintext
        string rawJson = File.ReadAllText(vaultPath);
        Assert.DoesNotContain(largeSecret, rawJson);
    }

    [Fact]
    public void TamperedCiphertext_FailsSeal()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        vault.Set("garrio/history-key", "History Key", Encoding.UTF8.GetBytes("super-secret-passphrase"), "utf8", "spoke-garrio", "personal");

        // Flip a byte in ciphertext on disk
        JsonNode root = JsonNode.Parse(File.ReadAllText(vaultPath))!;
        string ctB64 = root["entries"]!["garrio/history-key"]!["envelope"]!["ciphertext"]!.GetValue<string>();
        byte[] ct = Convert.FromBase64String(ctB64);
        ct[0] ^= 0xFF;
        root["entries"]!["garrio/history-key"]!["envelope"]!["ciphertext"] = Convert.ToBase64String(ct);
        File.WriteAllText(vaultPath, root.ToJsonString());

        Assert.Throws<InvalidDataException>(() => new VaultStore(vaultPath));
    }

    [Fact]
    public void SwappedEnvelopeBetweenSecrets_FailsSeal()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        vault.Set("garrio/account/irc/alice", "Alice", Encoding.UTF8.GetBytes("pw-alice"), "utf8", "spoke-garrio", "personal");
        vault.Set("garrio/account/irc/bob", "Bob", Encoding.UTF8.GetBytes("pw-bob"), "utf8", "spoke-garrio", "personal");

        // Swap Bob's envelope into Alice's entry
        JsonNode root = JsonNode.Parse(File.ReadAllText(vaultPath))!;
        JsonNode bobEnv = root["entries"]!["garrio/account/irc/bob"]!["envelope"]!.DeepClone();
        root["entries"]!["garrio/account/irc/alice"]!["envelope"] = bobEnv;
        File.WriteAllText(vaultPath, root.ToJsonString());

        Assert.Throws<InvalidDataException>(() => new VaultStore(vaultPath));
    }

    [Fact]
    public void ExpectedVersionMismatch_ThrowsVersionConflict()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        vault.Set("garrio/history-key", "History", Encoding.UTF8.GetBytes("v1"), "utf8", "spoke-garrio", "personal");

        var ex = Assert.Throws<EgoException>(() =>
            vault.Set("garrio/history-key", "History", Encoding.UTF8.GetBytes("v2"), "utf8", "spoke-garrio", "personal", expectedVersion: 99));
        Assert.Equal(EgoErrorCode.VersionConflict, ex.ErrorCode);
    }

    [Fact]
    public void V1Vault_IsSealedOnFirstStart_AndKeepsItsSecretsAndAV1Copy()
    {
        string vaultPath = CreateV1Vault();

        var vault = new VaultStore(vaultPath);
        Assert.False(vault.IsSealed);
        vault.Seal();

        var reloaded = new VaultStore(vaultPath);
        Assert.True(reloaded.IsSealed);
        Assert.Equal("pw-alice", Encoding.UTF8.GetString(reloaded.Get("garrio/account/irc/alice").Plaintext));
        var copy = new VaultStore(Path.Combine(_tempDir, "vault.v1.json"));
        Assert.Equal("pw-alice", Encoding.UTF8.GetString(copy.Get("garrio/account/irc/alice").Plaintext));
    }

    [Fact]
    public void EntryMovedUnderAnotherId_IsNotReturned()
    {
        string vaultPath = CreateV1Vault();
        EditJson(vaultPath, root => root["entries"]!["quaero/connection/a"] = root["entries"]!["garrio/account/irc/alice"]!.DeepClone());

        Assert.Throws<AuthenticationTagMismatchException>(() => new VaultStore(vaultPath).Get("quaero/connection/a"));
    }

    [Fact]
    public void SealedVault_RejectsEditedOwner_AndBeingRelabelledAsV1()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        new VaultStore(vaultPath).Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");

        EditJson(vaultPath, root => root["entries"]!["garrio/history-key"]!["metadata"]!["owner_caller"] = "spoke-quaero");
        Assert.Throws<InvalidDataException>(() => new VaultStore(vaultPath));

        EditJson(vaultPath, root => root["format_version"] = 1);
        Assert.ThrowsAny<CryptographicException>(() => new VaultStore(vaultPath).Get("garrio/history-key"));
    }

    [Fact]
    public void FailedWrite_LeavesMemoryAndDiskAsTheyWere()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath);
        vault.Set("garrio/history-key", "Key", "old"u8, "utf8", "spoke-garrio", "personal");

        using (new FileStream(vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.ThrowsAny<Exception>(() => vault.Set("garrio/history-key", "Key", "new"u8, "utf8", "spoke-garrio", "personal"));
            Assert.ThrowsAny<Exception>(() => vault.Delete("garrio/history-key"));
        }

        Assert.Equal("old", Encoding.UTF8.GetString(vault.Get("garrio/history-key").Plaintext));
        Assert.Equal("old", Encoding.UTF8.GetString(vault.ReadFromDisk("garrio/history-key")));
    }

    /// <summary>A vault as v0.1.0 wrote it: no seal, and the master key protected with the v1 entropy.</summary>
    private string CreateV1Vault()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        new VaultStore(vaultPath).Set("garrio/account/irc/alice", "Alice", "pw-alice"u8, "utf8", "spoke-garrio", "personal");
        EditJson(vaultPath, root =>
        {
            byte[] key = ProtectedData.Unprotect(Convert.FromBase64String(root["protected_master_key"]!.GetValue<string>()),
                "Spoke-Ego.MasterKey.v2"u8.ToArray(), DataProtectionScope.CurrentUser);
            root["protected_master_key"] = Convert.ToBase64String(
                ProtectedData.Protect(key, "Spoke-Ego.MasterKey.v1"u8.ToArray(), DataProtectionScope.CurrentUser));
            root["format_version"] = 1;
            root.AsObject().Remove("seal");
        });
        return vaultPath;
    }

    private static void EditJson(string path, Action<JsonNode> edit)
    {
        JsonNode root = JsonNode.Parse(File.ReadAllText(path))!;
        edit(root);
        File.WriteAllText(path, root.ToJsonString());
    }
}
