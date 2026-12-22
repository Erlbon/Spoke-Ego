using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spoke.Ego.Core;

/// <summary>
/// Persists per-caller grant policies (3858A). Exact secret_id match takes precedence over '<namespace>/*' wildcard.
/// The file is sealed with an HMAC; a missing, damaged or edited file means no grants, so every read asks or is denied.
/// </summary>
public sealed class GrantStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _filePath;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    private readonly byte[] _key;
    private Dictionary<string, GrantRecord> _grants;

    /// <param name="adoptUnsealed">True only while the vault is new or v1: accepts an unsealed v1 file, or none, and seals it.</param>
    public GrantStore(string filePath, byte[] key, bool adoptUnsealed, TimeProvider? time = null)
    {
        _filePath = filePath;
        _key = key;
        _time = time ?? TimeProvider.System;

        GrantRecord[]? grants = Load(adoptUnsealed);
        WasReset = grants is null;
        if (grants is null && File.Exists(_filePath))
            AtomicFile.KeepCopy(_filePath, "damaged-" + _time.GetUtcNow().ToString("yyyyMMddHHmmss"));

        _grants = (grants ?? []).ToDictionary(g => MakeKey(g.CallerId, g.Scope), StringComparer.Ordinal);
        if (adoptUnsealed || WasReset)
            Commit(_grants);
    }

    /// <summary>True when the grants file was missing, damaged or edited, and the grants were dropped.</summary>
    public bool WasReset { get; }

    private GrantRecord[]? Load(bool adoptUnsealed)
    {
        if (!File.Exists(_filePath))
            return adoptUnsealed ? [] : null;

        byte[] raw = File.ReadAllBytes(_filePath);
        try
        {
            using JsonDocument document = JsonDocument.Parse(raw);
            if (document.RootElement.ValueKind == JsonValueKind.Array)
            {
                if (!adoptUnsealed)
                    return null;
                AtomicFile.KeepCopy(_filePath, "v1");
                return document.Deserialize<GrantRecord[]>();
            }

            GrantFileModel? file = document.Deserialize<GrantFileModel>();
            return file is not null && CryptographicOperations.FixedTimeEquals(ComputeSeal(file.Grants), Convert.FromBase64String(file.SealBase64))
                ? file.Grants
                : null;
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return null;
        }
    }

    public GrantRecord SetGrant(string callerId, string scope, GrantPolicy policy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerId);
        SecretIdValidator.ValidateScope(scope);

        lock (_lock)
        {
            var grants = Copy();
            GrantRecord record = Put(grants, callerId, scope, policy);
            Commit(grants);
            return record;
        }
    }

    /// <summary>
    /// Stores the answer to a prompt, unless the policy changed while the person was being asked.
    /// </summary>
    public bool TryAnswerPrompt(string callerId, string secretId, string ownerCaller, GrantPolicy asked, GrantPolicy answer)
    {
        lock (_lock)
        {
            if (ResolvePolicy(callerId, secretId, ownerCaller) != asked)
                return false;

            SetGrant(callerId, secretId, answer);
            return true;
        }
    }

    /// <summary>
    /// Takes back standing permission. The caller must ask again, or is denied if it does not own the secret;
    /// a stricter rule (ask every time, Windows Hello, Deny) that removal would loosen stays in place.
    /// </summary>
    public bool RevokeGrant(string callerId, string scope, bool ownsScope)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerId);
        SecretIdValidator.ValidateScope(scope);

        lock (_lock)
        {
            var grants = Copy();
            bool isWildcard = scope.EndsWith("/*", StringComparison.Ordinal);
            List<GrantRecord> revoked = grants.Values
                .Where(g => string.Equals(g.CallerId, callerId, StringComparison.Ordinal) &&
                            (string.Equals(g.Scope, scope, StringComparison.Ordinal) ||
                             isWildcard && g.Policy == GrantPolicy.Silent && g.Scope.StartsWith(scope[..^1], StringComparison.Ordinal)))
                .ToList();

            GrantPolicy fallback = ownsScope ? GrantPolicy.AskOnce : GrantPolicy.Deny;
            if (!isWildcard)
            {
                string wildcardKey = MakeKey(callerId, SecretIdValidator.GetNamespace(scope) + "/*");
                if (grants.TryGetValue(wildcardKey, out GrantRecord? wildcard))
                {
                    fallback = wildcard.Policy;
                    if (revoked.Count == 0)
                        revoked.Add(new GrantRecord(string.Empty, callerId, scope, wildcard.Policy, wildcard.UpdatedUtc));
                }
            }

            if (revoked.Count == 0)
                return false;

            foreach (GrantRecord record in revoked)
            {
                GrantPolicy strictest = record.Policy > GrantPolicy.AskOnce ? record.Policy : GrantPolicy.AskOnce;
                if (fallback >= strictest)
                    grants.Remove(MakeKey(callerId, record.Scope));
                else
                    Put(grants, callerId, record.Scope, strictest);
            }

            Commit(grants);
            return true;
        }
    }

    /// <summary>True when any caller needs Windows Hello for the scope, a secret inside it, or the namespace around it.</summary>
    public bool RequiresHello(string scope)
    {
        string ns = scope[..scope.IndexOf('/')] + "/";
        bool isWildcard = scope.EndsWith("/*", StringComparison.Ordinal);
        lock (_lock)
        {
            return _grants.Values.Any(g => g.Policy == GrantPolicy.WindowsHello &&
                (isWildcard
                    ? g.Scope.StartsWith(ns, StringComparison.Ordinal)
                    : string.Equals(g.Scope, scope, StringComparison.Ordinal) || string.Equals(g.Scope, ns + "*", StringComparison.Ordinal)));
        }
    }

    public void RemoveGrantsForSecret(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            Commit(_grants
                .Where(kv => !string.Equals(kv.Value.Scope, secretId, StringComparison.Ordinal))
                .ToDictionary(StringComparer.Ordinal));
        }
    }

    public GrantRecord[] List(string? callerIdFilter = null)
    {
        lock (_lock)
        {
            IEnumerable<GrantRecord> query = _grants.Values;
            if (!string.IsNullOrWhiteSpace(callerIdFilter))
                query = query.Where(g => string.Equals(g.CallerId, callerIdFilter, StringComparison.Ordinal));
            return query
                .OrderBy(g => g.CallerId, StringComparer.Ordinal)
                .ThenBy(g => g.Scope, StringComparer.Ordinal)
                .ToArray();
        }
    }

    /// <summary>
    /// Resolves the effective policy for (callerId, secretId).
    /// Exact secret match wins over namespace wildcard; if no explicit grant exists:
    /// owning caller defaults to AskOnce (3858A), non-owning caller defaults to Deny.
    /// </summary>
    public GrantPolicy ResolvePolicy(string callerId, string secretId, string ownerCaller)
    {
        string ns = SecretIdValidator.GetNamespace(secretId);
        lock (_lock)
        {
            if (_grants.TryGetValue(MakeKey(callerId, secretId), out GrantRecord? exact))
                return exact.Policy;

            if (_grants.TryGetValue(MakeKey(callerId, ns + "/*"), out GrantRecord? wildcard))
                return wildcard.Policy;
        }

        if (string.Equals(callerId, ownerCaller, StringComparison.Ordinal) ||
            string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
            return GrantPolicy.AskOnce;

        return GrantPolicy.Deny;
    }

    public bool HasReadAccessToNamespace(string callerId, string ns)
    {
        if (string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
            return true;

        lock (_lock)
        {
            string prefix = ns + "/";
            return _grants.Values.Any(g =>
                string.Equals(g.CallerId, callerId, StringComparison.Ordinal) &&
                g.Policy != GrantPolicy.Deny &&
                (string.Equals(g.Scope, ns + "/*", StringComparison.Ordinal) || g.Scope.StartsWith(prefix, StringComparison.Ordinal)));
        }
    }

    private static string MakeKey(string callerId, string scope) => callerId + "|" + scope;

    private Dictionary<string, GrantRecord> Copy() => new(_grants, StringComparer.Ordinal);

    private GrantRecord Put(Dictionary<string, GrantRecord> grants, string callerId, string scope, GrantPolicy policy)
    {
        string key = MakeKey(callerId, scope);
        string grantId = grants.TryGetValue(key, out GrantRecord? existing) ? existing.GrantId : Guid.NewGuid().ToString("N");
        return grants[key] = new GrantRecord(grantId, callerId, scope, policy, _time.GetUtcNow());
    }

    private byte[] ComputeSeal(GrantRecord[] grants) => HMACSHA256.HashData(_key, JsonSerializer.SerializeToUtf8Bytes(grants));

    /// <summary>Writes the grants to disk first and only then uses them, so a failed write changes nothing.</summary>
    private void Commit(Dictionary<string, GrantRecord> grants)
    {
        GrantRecord[] records = grants.Values.ToArray();
        var file = new GrantFileModel(records, Convert.ToBase64String(ComputeSeal(records)));
        AtomicFile.WriteAllBytesUserOnly(_filePath, JsonSerializer.SerializeToUtf8Bytes(file, JsonOptions));
        _grants = grants;
    }

    private sealed record GrantFileModel(
        [property: JsonPropertyName("grants"), JsonRequired] GrantRecord[] Grants,
        [property: JsonPropertyName("seal"), JsonRequired] string SealBase64);
}
