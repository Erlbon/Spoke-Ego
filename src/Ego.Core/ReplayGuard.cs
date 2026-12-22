using System.Text.RegularExpressions;

namespace Spoke.Ego.Core;

/// <summary>
/// Rejects replayed nonces and timestamps outside the +/-30 second window (INTERFACE.md section 2).
/// </summary>
public sealed partial class ReplayGuard
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private readonly TimeSpan _window;

    [GeneratedRegex("^[0-9a-f]{32}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex NoncePattern();

    public ReplayGuard(TimeProvider? time = null, TimeSpan? window = null)
    {
        _time = time ?? TimeProvider.System;
        _window = window ?? EgoConstants.ReplayWindow;
    }

    public void ValidateAndRecord(RequestMeta? meta)
    {
        if (meta is null || string.IsNullOrEmpty(meta.Nonce) || !NoncePattern().IsMatch(meta.Nonce))
            throw new EgoException(EgoErrorCode.ReplayDetected, "Request must include a 32-char lowercase hex nonce.");

        DateTimeOffset now = _time.GetUtcNow();
        TimeSpan skew = (now - meta.Ts).Duration();
        if (skew > _window)
            throw new EgoException(EgoErrorCode.ReplayDetected, "Request timestamp is outside the allowed window.");

        lock (_lock)
        {
            DateTimeOffset cutoff = now - _window - _window;
            if (_seen.Count > 256)
            {
                List<string>? expired = null;
                foreach (var kv in _seen)
                {
                    if (kv.Value < cutoff)
                        (expired ??= []).Add(kv.Key);
                }
                if (expired is not null)
                {
                    foreach (string key in expired)
                        _seen.Remove(key);
                }
            }

            if (!_seen.TryAdd(meta.Nonce, now))
                throw new EgoException(EgoErrorCode.ReplayDetected, "Request nonce has already been used.");
        }
    }
}
