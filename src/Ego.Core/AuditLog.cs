using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Spoke.Ego.Core;

/// <summary>
/// Append-only SHA-256 hash-chained audit log (JSONL). Never stores secret values.
/// </summary>
public sealed class AuditLog
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly string _filePath;
    private readonly Lock _lock = new();
    private readonly TimeProvider _time;
    private long _lastSeq;
    private string _lastHash = GenesisHash;

    public AuditLog(string filePath, TimeProvider? time = null)
    {
        _filePath = filePath;
        _time = time ?? TimeProvider.System;
        string? dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        LoadTailState();
    }

    private void LoadTailState()
    {
        if (!File.Exists(_filePath))
            return;

        string? lastLine = null;
        foreach (string line in File.ReadLines(_filePath, Encoding.UTF8))
        {
            if (!string.IsNullOrWhiteSpace(line))
                lastLine = line;
        }

        if (lastLine is null)
            return;

        AuditEntry? entry = JsonSerializer.Deserialize<AuditEntry>(lastLine);
        if (entry is not null)
        {
            _lastSeq = entry.Seq;
            _lastHash = entry.EntryHash;
        }
    }

    public AuditEntry Append(string callerId, string action, string secretId, string outcome, string policy)
    {
        lock (_lock)
        {
            long seq = _lastSeq + 1;
            DateTimeOffset ts = _time.GetUtcNow();
            string prevHash = _lastHash;
            string entryHash = ComputeHash(seq, ts, callerId, action, secretId, outcome, policy, prevHash);

            var entry = new AuditEntry(seq, ts, callerId, action, secretId, outcome, policy, prevHash, entryHash);
            string json = JsonSerializer.Serialize(entry);

            using (var stream = new FileStream(_filePath, FileMode.Append, FileAccess.Write, FileShare.Read))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                writer.WriteLine(json);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }

            _lastSeq = seq;
            _lastHash = entryHash;
            return entry;
        }
    }

    public AuditEntry[] Tail(int limit = 50, long? beforeSeq = null)
    {
        if (limit <= 0) limit = 50;
        if (limit > 500) limit = 500;

        lock (_lock)
        {
            if (!File.Exists(_filePath))
                return [];

            var entries = new List<AuditEntry>();
            foreach (string line in File.ReadLines(_filePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                AuditEntry? entry = JsonSerializer.Deserialize<AuditEntry>(line);
                if (entry is null) continue;
                if (beforeSeq.HasValue && entry.Seq >= beforeSeq.Value) continue;
                entries.Add(entry);
            }

            if (entries.Count <= limit)
                return entries.ToArray();

            return entries.GetRange(entries.Count - limit, limit).ToArray();
        }
    }

    public AuditVerifyResult Verify()
    {
        lock (_lock)
        {
            if (!File.Exists(_filePath))
                return new AuditVerifyResult(true, 0, null);

            long expectedSeq = 1;
            string expectedPrevHash = GenesisHash;
            long checkedCount = 0;

            foreach (string line in File.ReadLines(_filePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;

                AuditEntry? entry;
                try
                {
                    entry = JsonSerializer.Deserialize<AuditEntry>(line);
                }
                catch (JsonException)
                {
                    return new AuditVerifyResult(false, checkedCount, expectedSeq);
                }

                if (entry is null)
                    return new AuditVerifyResult(false, checkedCount, expectedSeq);

                if (entry.Seq != expectedSeq || !string.Equals(entry.PrevHash, expectedPrevHash, StringComparison.Ordinal))
                    return new AuditVerifyResult(false, checkedCount, expectedSeq);

                string recomputed = ComputeHash(
                    entry.Seq,
                    entry.Ts,
                    entry.CallerId,
                    entry.Action,
                    entry.SecretId,
                    entry.Outcome,
                    entry.Policy,
                    entry.PrevHash);

                if (!string.Equals(entry.EntryHash, recomputed, StringComparison.Ordinal))
                    return new AuditVerifyResult(false, checkedCount, entry.Seq);

                expectedSeq++;
                expectedPrevHash = entry.EntryHash;
                checkedCount++;
            }

            return new AuditVerifyResult(true, checkedCount, null);
        }
    }

    private static string ComputeHash(
        long seq,
        DateTimeOffset ts,
        string callerId,
        string action,
        string secretId,
        string outcome,
        string policy,
        string prevHash)
    {
        string canonical = string.Join('|',
            seq.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ts.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            callerId,
            action,
            secretId,
            outcome,
            policy,
            prevHash);

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexStringLower(hash);
    }
}
