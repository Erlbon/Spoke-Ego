using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spoke.Ego.Core;

/// <summary>
/// Envelope-encrypted local secrets store (3851A):
/// - Random 256-bit DEK per secret, encrypting the payload with AES-256-GCM + AAD bound to secret_id/namespace/version.
/// - Random 256-bit master key wraps each DEK with AES-256-GCM.
/// - Master key protected at rest via IMasterKeyProtector (DPAPI CurrentUser).
/// - Secret metadata is stored outside ciphertext so listing never decrypts secrets.
/// - Format v2 seals all entries, metadata included, with an HMAC keyed from the master key. A v1 vault is upgraded by <see cref="Seal"/>.
/// </summary>
public sealed class VaultStore
{
    public const int FormatVersion = 2;
    private const int UnsealedFormatVersion = 1;
    private const int KeyBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string _vaultPath;
    private readonly IMasterKeyProtector _protector;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    private VaultFileModel _state;

    public VaultStore(string vaultPath, IMasterKeyProtector? protector = null, TimeProvider? time = null)
    {
        _vaultPath = vaultPath;
        _protector = protector ?? new DpapiMasterKeyProtector();
        _time = time ?? TimeProvider.System;
        _state = File.Exists(vaultPath) ? Load() : CreateNew();
        IsSealed = File.Exists(vaultPath) && _state.FormatVersion == FormatVersion;
    }

    /// <summary>False for a new or v1 vault until its first write: only then may grants and audit log be adopted without a seal.</summary>
    public bool IsSealed { get; private set; }

    /// <summary>Writes a new or v1 vault to disk in the sealed format. Call once the grants and the audit log are sealed.</summary>
    public void Seal()
    {
        lock (_lock)
        {
            if (!IsSealed)
                Commit(_state.Entries);
        }
    }

    public byte[] DeriveKey(string purpose)
    {
        lock (_lock)
        {
            return DeriveKey(_state, purpose);
        }
    }

    private byte[] DeriveKey(VaultFileModel model, string purpose)
    {
        byte[] masterKey = UnprotectMasterKey(model);
        try
        {
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, KeyBytes, info: Encoding.UTF8.GetBytes("Spoke-Ego." + purpose));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private VaultFileModel Load()
    {
        VaultFileModel? loaded = JsonSerializer.Deserialize<VaultFileModel>(File.ReadAllBytes(_vaultPath));
        if (loaded is null || loaded.FormatVersion is not (UnsealedFormatVersion or FormatVersion) || string.IsNullOrEmpty(loaded.ProtectedMasterKeyBase64))
            throw new InvalidDataException("Vault file is corrupt or has an unsupported format version.");

        if (loaded.FormatVersion == FormatVersion &&
            !CryptographicOperations.FixedTimeEquals(ComputeSeal(loaded), Convert.FromBase64String(loaded.SealBase64)))
            throw new InvalidDataException("Vault file was changed outside Spoke-Ego. Restore vault.json from a backup.");
        return loaded;
    }

    private VaultFileModel CreateNew()
    {
        byte[] masterKey = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            return new VaultFileModel
            {
                FormatVersion = FormatVersion,
                ProtectedMasterKeyBase64 = Convert.ToBase64String(_protector.Protect(masterKey))
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private byte[] ComputeSeal(VaultFileModel model) =>
        HMACSHA256.HashData(DeriveKey(model, "vault-seal"), JsonSerializer.SerializeToUtf8Bytes(model.Entries));

    public SecretMetadata Set(
        string secretId,
        string label,
        ReadOnlySpan<byte> plaintext,
        string encoding,
        string ownerCaller,
        string profile,
        int? expectedVersion = null)
    {
        SecretIdValidator.Validate(secretId);
        if (plaintext.Length == 0)
            throw new EgoException(EgoErrorCode.InvalidRequest, "Secret value must not be empty.");

        string ns = SecretIdValidator.GetNamespace(secretId);
        DateTimeOffset now = _time.GetUtcNow();

        lock (_lock)
        {
            bool existed = _state.Entries.TryGetValue(secretId, out VaultEntryModel? existing);
            if (expectedVersion.HasValue)
            {
                int currentVersion = existed ? existing!.Metadata.Version : 0;
                if (currentVersion != expectedVersion.Value)
                    throw new EgoException(EgoErrorCode.VersionConflict, $"Expected version {expectedVersion.Value}, actual {currentVersion}.");
            }

            int nextVersion = existed ? existing!.Metadata.Version + 1 : 1;
            DateTimeOffset createdUtc = existed ? existing!.Metadata.CreatedUtc : now;

            var metadata = new SecretMetadata(
                secretId,
                ns,
                string.IsNullOrWhiteSpace(label) ? secretId : label.Trim(),
                ownerCaller,
                string.IsNullOrWhiteSpace(profile) ? "personal" : profile.Trim(),
                createdUtc,
                now,
                nextVersion,
                string.IsNullOrWhiteSpace(encoding) ? "utf8" : encoding);

            VaultEnvelopeModel envelope = EncryptEnvelope(secretId, ns, nextVersion, plaintext);
            Commit(new Dictionary<string, VaultEntryModel>(_state.Entries, StringComparer.Ordinal)
            {
                [secretId] = new VaultEntryModel { Metadata = metadata, Envelope = envelope }
            });
            return metadata;
        }
    }

    public (SecretMetadata Metadata, byte[] Plaintext) Get(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            return Get(_state, secretId);
        }
    }

    /// <summary>Reads the secret from the vault file instead of memory, to prove that a write reached the disk.</summary>
    public byte[] ReadFromDisk(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            return Get(Load(), secretId).Plaintext;
        }
    }

    private (SecretMetadata Metadata, byte[] Plaintext) Get(VaultFileModel model, string secretId)
    {
        if (!model.Entries.TryGetValue(secretId, out VaultEntryModel? entry))
            throw new EgoException(EgoErrorCode.NotFound, $"Secret '{secretId}' not found.");

        // Bound to the requested ID, not the one the entry claims, so an entry moved under another ID fails.
        byte[] plaintext = DecryptEnvelope(model, secretId, SecretIdValidator.GetNamespace(secretId), entry.Metadata.Version, entry.Envelope);
        return (entry.Metadata, plaintext);
    }

    public SecretMetadata? TryGetMetadata(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            return _state.Entries.TryGetValue(secretId, out VaultEntryModel? entry) ? entry.Metadata : null;
        }
    }

    public bool Delete(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            var entries = new Dictionary<string, VaultEntryModel>(_state.Entries, StringComparer.Ordinal);
            if (!entries.Remove(secretId))
                return false;

            Commit(entries);
            return true;
        }
    }

    public SecretMetadata[] ListMetadata(string? namespaceFilter = null)
    {
        lock (_lock)
        {
            IEnumerable<SecretMetadata> query = _state.Entries.Values.Select(e => e.Metadata);
            if (!string.IsNullOrWhiteSpace(namespaceFilter))
                query = query.Where(m => string.Equals(m.Namespace, namespaceFilter, StringComparison.Ordinal));
            return query.OrderBy(m => m.SecretId, StringComparer.Ordinal).ToArray();
        }
    }

    private VaultEnvelopeModel EncryptEnvelope(string secretId, string ns, int version, ReadOnlySpan<byte> plaintext)
    {
        byte[] masterKey = UnprotectMasterKey(_state);
        byte[] dek = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            byte[] dataNonce = RandomNumberGenerator.GetBytes(NonceBytes);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] dataTag = new byte[TagBytes];
            byte[] dataAad = BuildDataAad(secretId, ns, version);

            using (var dataAes = new AesGcm(dek, TagBytes))
            {
                dataAes.Encrypt(dataNonce, plaintext, ciphertext, dataTag, dataAad);
            }

            byte[] wrapNonce = RandomNumberGenerator.GetBytes(NonceBytes);
            byte[] wrappedDek = new byte[dek.Length];
            byte[] wrapTag = new byte[TagBytes];
            byte[] wrapAad = BuildWrapAad(secretId, version);

            using (var wrapAes = new AesGcm(masterKey, TagBytes))
            {
                wrapAes.Encrypt(wrapNonce, dek, wrappedDek, wrapTag, wrapAad);
            }

            return new VaultEnvelopeModel
            {
                WrappedDekBase64 = Convert.ToBase64String(wrappedDek),
                WrapNonceBase64 = Convert.ToBase64String(wrapNonce),
                WrapTagBase64 = Convert.ToBase64String(wrapTag),
                CiphertextBase64 = Convert.ToBase64String(ciphertext),
                DataNonceBase64 = Convert.ToBase64String(dataNonce),
                DataTagBase64 = Convert.ToBase64String(dataTag)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private byte[] DecryptEnvelope(VaultFileModel model, string secretId, string ns, int version, VaultEnvelopeModel envelope)
    {
        byte[] masterKey = UnprotectMasterKey(model);
        byte[] dek = new byte[KeyBytes];
        try
        {
            byte[] wrappedDek = Convert.FromBase64String(envelope.WrappedDekBase64);
            byte[] wrapNonce = Convert.FromBase64String(envelope.WrapNonceBase64);
            byte[] wrapTag = Convert.FromBase64String(envelope.WrapTagBase64);
            byte[] wrapAad = BuildWrapAad(secretId, version);

            using (var wrapAes = new AesGcm(masterKey, TagBytes))
            {
                wrapAes.Decrypt(wrapNonce, wrappedDek, wrapTag, dek, wrapAad);
            }

            byte[] ciphertext = Convert.FromBase64String(envelope.CiphertextBase64);
            byte[] dataNonce = Convert.FromBase64String(envelope.DataNonceBase64);
            byte[] dataTag = Convert.FromBase64String(envelope.DataTagBase64);
            byte[] dataAad = BuildDataAad(secretId, ns, version);
            byte[] plaintext = new byte[ciphertext.Length];

            using (var dataAes = new AesGcm(dek, TagBytes))
            {
                dataAes.Decrypt(dataNonce, ciphertext, dataTag, plaintext, dataAad);
            }

            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private static byte[] BuildDataAad(string secretId, string ns, int version) =>
        Encoding.UTF8.GetBytes($"ego-v1|data|{secretId}|{ns}|{version}");

    private static byte[] BuildWrapAad(string secretId, int version) =>
        Encoding.UTF8.GetBytes($"ego-v1|wrap|{secretId}|{version}");

    private byte[] UnprotectMasterKey(VaultFileModel model) =>
        _protector.Unprotect(Convert.FromBase64String(model.ProtectedMasterKeyBase64), model.FormatVersion);

    /// <summary>Writes the entries to disk first and only then uses them, so a failed write changes nothing.</summary>
    private void Commit(Dictionary<string, VaultEntryModel> entries)
    {
        var next = new VaultFileModel
        {
            FormatVersion = FormatVersion,
            ProtectedMasterKeyBase64 = _state.ProtectedMasterKeyBase64,
            Entries = entries
        };

        if (_state.FormatVersion == UnsealedFormatVersion)
        {
            AtomicFile.KeepCopy(_vaultPath, "v1");
            byte[] masterKey = UnprotectMasterKey(_state);
            try
            {
                next.ProtectedMasterKeyBase64 = Convert.ToBase64String(_protector.Protect(masterKey));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }

        next.SealBase64 = Convert.ToBase64String(ComputeSeal(next));
        AtomicFile.WriteAllBytesUserOnly(_vaultPath, JsonSerializer.SerializeToUtf8Bytes(next, JsonOptions));
        _state = next;
        IsSealed = true;
    }

    private sealed class VaultFileModel
    {
        [JsonPropertyName("format_version")]
        public int FormatVersion { get; set; }

        [JsonPropertyName("protected_master_key")]
        public string ProtectedMasterKeyBase64 { get; set; } = string.Empty;

        [JsonPropertyName("entries")]
        public Dictionary<string, VaultEntryModel> Entries { get; set; } = new(StringComparer.Ordinal);

        [JsonPropertyName("seal")]
        public string SealBase64 { get; set; } = string.Empty;
    }

    private sealed class VaultEntryModel
    {
        [JsonPropertyName("metadata")]
        public required SecretMetadata Metadata { get; set; }

        [JsonPropertyName("envelope")]
        public required VaultEnvelopeModel Envelope { get; set; }
    }

    private sealed class VaultEnvelopeModel
    {
        [JsonPropertyName("wrapped_dek")]
        public string WrappedDekBase64 { get; set; } = string.Empty;

        [JsonPropertyName("wrap_nonce")]
        public string WrapNonceBase64 { get; set; } = string.Empty;

        [JsonPropertyName("wrap_tag")]
        public string WrapTagBase64 { get; set; } = string.Empty;

        [JsonPropertyName("ciphertext")]
        public string CiphertextBase64 { get; set; } = string.Empty;

        [JsonPropertyName("data_nonce")]
        public string DataNonceBase64 { get; set; } = string.Empty;

        [JsonPropertyName("data_tag")]
        public string DataTagBase64 { get; set; } = string.Empty;
    }
}
