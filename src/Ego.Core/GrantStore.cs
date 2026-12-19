using System.Text.Json;

namespace Spoke.Ego.Core;

/// <summary>
/// Persists per-caller grant policies (3858A). Exact secret_id match takes precedence over '<namespace>/*' wildcard.
/// </summary>
public sealed class GrantStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _filePath;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, GrantRecord> _grants;

    public GrantStore(string filePath, TimeProvider? time = null)
    {
        _filePath = filePath;
        _time = time ?? TimeProvider.System;
        _grants = Load();
    }

    private Dictionary<string, GrantRecord> Load()
    {
        var map = new Dictionary<string, GrantRecord>(StringComparer.Ordinal);
        if (!File.Exists(_filePath))
            return map;

        GrantRecord[]? list = JsonSerializer.Deserialize<GrantRecord[]>(File.ReadAllBytes(_filePath));
        if (list is null) return map;

        foreach (GrantRecord record in list)
            map[MakeKey(record.CallerId, record.Scope)] = record;

        return map;
    }

    public GrantRecord SetGrant(string callerId, string scope, GrantPolicy policy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerId);
        SecretIdValidator.ValidateScope(scope);

        lock (_lock)
        {
            string key = MakeKey(callerId, scope);
            string grantId = _grants.TryGetValue(key, out GrantRecord? existing)
                ? existing.GrantId
                : Guid.NewGuid().ToString("N");

            var record = new GrantRecord(grantId, callerId, scope, policy, _time.GetUtcNow());
            _grants[key] = record;
            Persist();
            return record;
        }
    }

    public bool RevokeGrant(string callerId, string scope)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerId);
        SecretIdValidator.ValidateScope(scope);

        lock (_lock)
        {
            if (!_grants.Remove(MakeKey(callerId, scope)))
                return false;

            Persist();
            return true;
        }
    }

    public void RemoveGrantsForSecret(string secretId)
    {
        SecretIdValidator.Validate(secretId);
        lock (_lock)
        {
            List<string> toRemove = _grants
                .Where(kv => string.Equals(kv.Value.Scope, secretId, StringComparison.Ordinal))
                .Select(kv => kv.Key)
                .ToList();

            if (toRemove.Count == 0)
                return;

            foreach (string key in toRemove)
                _grants.Remove(key);

            Persist();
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

    private void Persist()
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(_grants.Values.ToArray(), JsonOptions);
        AtomicFile.WriteAllBytesUserOnly(_filePath, json);
    }
}
