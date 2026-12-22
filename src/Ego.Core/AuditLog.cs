using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spoke.Ego.Core;

/// <summary>
/// Append-only audit log (JSONL), hash-chained with HMAC-SHA256. A sealed head file next to it records the last entry,
/// so a cut-off end or a deleted log shows. Entries from before v2 have plain SHA-256 hashes. Never stores secret values.
/// </summary>
public sealed class AuditLog
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly string _filePath;
    private readonly string _headPath;
    private readonly byte[] _key;
    private readonly Lock _lock = new();
    private readonly TimeProvider _time;
    private AuditHead _head = new(0, GenesisHash, 0, null, string.Empty);

    /// <param name="adoptUnsealed">True only while the vault is new or v1: accepts a log without a head file and seals it.</param>
    public AuditLog(string filePath, byte[] key, bool adoptUnsealed, TimeProvider? time = null)
    {
        _filePath = filePath;
        _headPath = Path.ChangeExtension(filePath, "head.json");
        _key = key;
        _time = time ?? TimeProvider.System;
        string? dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        LoadTailState(adoptUnsealed);
    }

    private void LoadTailState(bool adoptUnsealed)
    {
        AuditHead? saved = LoadHead();
        (AuditEntry? last, bool containsSaved, bool repaired) = RepairTail(saved);

        long lastSeq = last?.Seq ?? 0;
        string lastHash = last?.EntryHash ?? GenesisHash;
        if (saved is not null)
            _head = new AuditHead(lastSeq, lastHash, saved.LegacySeq, saved.BrokenSeq ?? (containsSaved ? null : lastSeq + 1), string.Empty);
        else if (adoptUnsealed)
            _head = new AuditHead(lastSeq, lastHash, lastSeq, null, string.Empty);
        else
            _head = new AuditHead(lastSeq, lastHash, 0, lastSeq + 1, string.Empty);

        SaveHead();
        if (repaired)
            Append("ego-daemon", "audit.repair", "*", "damaged_end_removed", "none");
    }

    private AuditHead? LoadHead()
    {
        if (!File.Exists(_headPath))
            return null;
        try
        {
            AuditHead? head = JsonSerializer.Deserialize<AuditHead>(File.ReadAllBytes(_headPath));
            return head is not null && string.Equals(head.SealHex, ComputeHeadSeal(head), StringComparison.Ordinal) ? head : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Finds the last readable entry. A crash or a full disk can leave half a line behind it: that is moved to a
    /// "damaged" file so the daemon can start and the chain can go on.
    /// </summary>
    private (AuditEntry? Last, bool ContainsSaved, bool Repaired) RepairTail(AuditHead? saved)
    {
        bool containsSaved = saved is { Seq: 0 };
        if (!File.Exists(_filePath))
            return (null, containsSaved, false);

        byte[] raw = File.ReadAllBytes(_filePath);
        AuditEntry? last = null;
        int goodEnd = 0;
        for (int start = 0; start < raw.Length;)
        {
            int newline = Array.IndexOf(raw, (byte)'\n', start);
            int end = newline < 0 ? raw.Length : newline + 1;
            if (TryParse(Encoding.UTF8.GetString(raw, start, end - start)) is { } entry)
            {
                last = entry;
                goodEnd = end;
                containsSaved |= saved is not null && entry.Seq == saved.Seq && string.Equals(entry.EntryHash, saved.EntryHash, StringComparison.Ordinal);
            }
            start = end;
        }

        bool repaired = raw.AsSpan(goodEnd).ContainsAnyExcept((byte)'\r', (byte)'\n');
        if (repaired)
            AtomicFile.KeepCopy(_filePath, "damaged-" + _time.GetUtcNow().ToString("yyyyMMddHHmmss"));

        bool missingNewline = goodEnd > 0 && raw[goodEnd - 1] != '\n';
        if (goodEnd < raw.Length || missingNewline)
        {
            using var stream = new FileStream(_filePath, FileMode.Open, FileAccess.Write, FileShare.Read);
            stream.SetLength(goodEnd);
            stream.Seek(0, SeekOrigin.End);
            if (missingNewline)
                stream.WriteByte((byte)'\n');
            stream.Flush(flushToDisk: true);
        }

        return (last, containsSaved, repaired);
    }

    private static AuditEntry? TryParse(string line)
    {
        try
        {
            return JsonSerializer.Deserialize<AuditEntry>(line);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public AuditEntry Append(string callerId, string action, string secretId, string outcome, string policy)
    {
        lock (_lock)
        {
            long seq = _head.Seq + 1;
            DateTimeOffset ts = _time.GetUtcNow();
            string prevHash = _head.EntryHash;
            string entryHash = ComputeHash(seq, ts, callerId, action, secretId, outcome, policy, prevHash);
            var entry = new AuditEntry(seq, ts, callerId, action, secretId, outcome, policy, prevHash, entryHash);
            AuditHead previous = _head;

            using var stream = new FileStream(_filePath, FileMode.Append, FileAccess.Write, FileShare.Read);
            long length = stream.Length;
            try
            {
                stream.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + Environment.NewLine));
                stream.Flush(flushToDisk: true);
                _head = _head with { Seq = seq, EntryHash = entryHash };
                SaveHead();
            }
            catch
            {
                _head = previous;
                stream.SetLength(length);
                throw;
            }

            return entry;
        }
    }

    private void SaveHead() =>
        AtomicFile.WriteAllBytesUserOnly(_headPath, JsonSerializer.SerializeToUtf8Bytes(_head with { SealHex = ComputeHeadSeal(_head) }));

    private string ComputeHeadSeal(AuditHead head) => ComputeHmac("head", head.Seq, head.EntryHash, head.LegacySeq, head.BrokenSeq);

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
                AuditEntry? entry = TryParse(line);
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
            if (_head.BrokenSeq is not null)
                return new AuditVerifyResult(false, _head.BrokenSeq.Value - 1, _head.BrokenSeq);

            long expectedSeq = 1;
            string expectedPrevHash = GenesisHash;
            long checkedCount = 0;

            foreach (string line in File.Exists(_filePath) ? File.ReadLines(_filePath, Encoding.UTF8) : [])
            {
                if (string.IsNullOrWhiteSpace(line)) continue;

                AuditEntry? entry = TryParse(line);
                if (entry is null)
                    return new AuditVerifyResult(false, checkedCount, expectedSeq);

                if (entry.Seq != expectedSeq || !string.Equals(entry.PrevHash, expectedPrevHash, StringComparison.Ordinal))
                    return new AuditVerifyResult(false, checkedCount, expectedSeq);

                string recomputed = (entry.Seq <= _head.LegacySeq ? (EntryHasher)ComputeLegacyHash : ComputeHash)(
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

            // The file must reach the last entry written: a cut-off end is a valid chain on its own.
            if (checkedCount != _head.Seq || !string.Equals(expectedPrevHash, _head.EntryHash, StringComparison.Ordinal))
                return new AuditVerifyResult(false, checkedCount, expectedSeq);

            return new AuditVerifyResult(true, checkedCount, null);
        }
    }

    private delegate string EntryHasher(long seq, DateTimeOffset ts, string callerId, string action, string secretId, string outcome, string policy, string prevHash);

    private string ComputeHash(long seq, DateTimeOffset ts, string callerId, string action, string secretId, string outcome, string policy, string prevHash) =>
        ComputeHmac("entry", seq, ts.ToUniversalTime(), callerId, action, secretId, outcome, policy, prevHash);

    private string ComputeHmac(params object?[] fields) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(_key, JsonSerializer.SerializeToUtf8Bytes(fields)));

    private static string ComputeLegacyHash(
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

    /// <param name="LegacySeq">Last entry hashed with plain SHA-256, before v2.</param>
    /// <param name="BrokenSeq">First entry missing when the log was found cut off, deleted or without its head; never cleared.</param>
    private sealed record AuditHead(
        [property: JsonPropertyName("seq")] long Seq,
        [property: JsonPropertyName("entry_hash")] string EntryHash,
        [property: JsonPropertyName("legacy_seq")] long LegacySeq,
        [property: JsonPropertyName("broken_seq")] long? BrokenSeq,
        [property: JsonPropertyName("seal")] string SealHex);
}
