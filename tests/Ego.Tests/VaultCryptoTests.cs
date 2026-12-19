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
    public void TamperedCiphertext_FailsAuthenticationTag()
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

        var reloaded = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        Assert.Throws<AuthenticationTagMismatchException>(() => reloaded.Get("garrio/history-key"));
    }

    [Fact]
    public void SwappedEnvelopeBetweenSecrets_FailsAadVerification()
    {
        string vaultPath = Path.Combine(_tempDir, "vault.json");
        var vault = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        vault.Set("garrio/account/irc/alice", "Alice", Encoding.UTF8.GetBytes("pw-alice"), "utf8", "spoke-garrio", "personal");
        vault.Set("garrio/account/irc/bob", "Bob", Encoding.UTF8.GetBytes("pw-bob"), "utf8", "spoke-garrio", "personal");

        // Swap Bob's envelope into Alice's entry — must fail because AAD binds secret_id
        JsonNode root = JsonNode.Parse(File.ReadAllText(vaultPath))!;
        JsonNode bobEnv = root["entries"]!["garrio/account/irc/bob"]!["envelope"]!.DeepClone();
        root["entries"]!["garrio/account/irc/alice"]!["envelope"] = bobEnv;
        File.WriteAllText(vaultPath, root.ToJsonString());

        var reloaded = new VaultStore(vaultPath, new DpapiMasterKeyProtector());
        Assert.Throws<AuthenticationTagMismatchException>(() => reloaded.Get("garrio/account/irc/alice"));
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
}
