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
/// </summary>
public sealed class VaultStore
{
    private const int VaultFormatVersion = 1;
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
        _state = LoadOrCreate();
    }

    private VaultFileModel LoadOrCreate()
    {
        if (File.Exists(_vaultPath))
        {
            byte[] raw = File.ReadAllBytes(_vaultPath);
            VaultFileModel? loaded = JsonSerializer.Deserialize<VaultFileModel>(raw);
            if (loaded is null || loaded.FormatVersion != VaultFormatVersion || string.IsNullOrEmpty(loaded.ProtectedMasterKeyBase64))
                throw new InvalidDataException("Vault file is corrupt or has an unsupported format version.");
            return loaded;
        }

        byte[] masterKey = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            byte[] protectedMasterKey = _protector.Protect(masterKey);
            var created = new VaultFileModel
            {
                FormatVersion = VaultFormatVersion,
                ProtectedMasterKeyBase64 = Convert.ToBase64String(protectedMasterKey),
                Entries = new Dictionary<string, VaultEntryModel>(StringComparer.Ordinal)
            };
            Persist(created);
            return created;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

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
            _state.Entries[secretId] = new VaultEntryModel
            {
                Metadata = metadata,
                Envelope = envelope
            };

            Persist(_state);
            return metadata;
        }
    }

    public (SecretMetadata Metadata, byte[] Plaintext) Get(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            if (!_state.Entries.TryGetValue(secretId, out VaultEntryModel? entry))
                throw new EgoException(EgoErrorCode.NotFound, $"Secret '{secretId}' not found.");

            byte[] plaintext = DecryptEnvelope(entry.Metadata.SecretId, entry.Metadata.Namespace, entry.Metadata.Version, entry.Envelope);
            return (entry.Metadata, plaintext);
        }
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
            if (!_state.Entries.Remove(secretId))
                return false;

            Persist(_state);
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
        byte[] masterKey = _protector.Unprotect(Convert.FromBase64String(_state.ProtectedMasterKeyBase64));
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

    private byte[] DecryptEnvelope(string secretId, string ns, int version, VaultEnvelopeModel envelope)
    {
        byte[] masterKey = _protector.Unprotect(Convert.FromBase64String(_state.ProtectedMasterKeyBase64));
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
        Encoding.UTF8.GetBytes($"ego-v{VaultFormatVersion}|data|{secretId}|{ns}|{version}");

    private static byte[] BuildWrapAad(string secretId, int version) =>
        Encoding.UTF8.GetBytes($"ego-v{VaultFormatVersion}|wrap|{secretId}|{version}");

    private void Persist(VaultFileModel model)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(model, JsonOptions);
        AtomicFile.WriteAllBytesUserOnly(_vaultPath, json);
    }

    private sealed class VaultFileModel
    {
        [JsonPropertyName("format_version")]
        public int FormatVersion { get; set; }

        [JsonPropertyName("protected_master_key")]
        public string ProtectedMasterKeyBase64 { get; set; } = string.Empty;

        [JsonPropertyName("entries")]
        public Dictionary<string, VaultEntryModel> Entries { get; set; } = new(StringComparer.Ordinal);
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
