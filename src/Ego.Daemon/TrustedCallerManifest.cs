using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Spoke.Ego.Core;

namespace Spoke.Ego.Daemon;

public sealed record TrustedCallerEntry(
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("sha256")] string Sha256);

/// <param name="IsStillTrusted">False once the manifest no longer lists the caller at the path it connected from.</param>
/// <param name="AlwaysAsk">True when the manifest gives no path for the caller: the person is asked before every read.</param>
public sealed record VerifiedCaller(string CallerId, Func<bool> IsStillTrusted, bool AlwaysAsk = false);

public interface ICallerVerifier
{
    VerifiedCaller VerifyClient(NamedPipeServerStream pipe);
}

/// <summary>
/// Resolves the connected named-pipe client PID -> full executable path -> SHA-256 hash
/// and verifies it against the trusted callers manifest (3852A).
/// </summary>
public sealed class WindowsCallerVerifier : ICallerVerifier
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private readonly string? _manifestPath;
    private readonly object _reloadLock = new();
    private IReadOnlyList<TrustedCallerEntry> _entries;
    private DateTime _lastWriteUtc;

    public WindowsCallerVerifier(IReadOnlyList<TrustedCallerEntry> entries)
    {
        _entries = entries ?? [];
    }

    private WindowsCallerVerifier(string manifestPath)
    {
        _manifestPath = manifestPath;
        _entries = LoadEntries(manifestPath, out _lastWriteUtc);
    }

    public static WindowsCallerVerifier FromManifestFile(string manifestPath)
        => new(manifestPath);

    private static IReadOnlyList<TrustedCallerEntry> LoadEntries(string path, out DateTime lastWriteUtc)
    {
        if (!File.Exists(path))
        {
            lastWriteUtc = DateTime.MinValue;
            return [];
        }

        lastWriteUtc = File.GetLastWriteTimeUtc(path);
        byte[] raw = File.ReadAllBytes(path);
        try
        {
            return JsonSerializer.Deserialize<TrustedCallerEntry[]>(raw) ?? [];
        }
        catch (JsonException)
        {
            return [];   // an unreadable list trusts nobody
        }
    }

    private IReadOnlyList<TrustedCallerEntry> GetCurrentEntries()
    {
        if (_manifestPath is null)
            return _entries;

        lock (_reloadLock)
        {
            DateTime currentWrite = File.Exists(_manifestPath)
                ? File.GetLastWriteTimeUtc(_manifestPath)
                : DateTime.MinValue;
            if (currentWrite != _lastWriteUtc)
            {
                try
                {
                    _entries = LoadEntries(_manifestPath, out DateTime loadedWrite);
                    _lastWriteUtc = loadedWrite;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // The file is being replaced right now: keep the last list, the next call reads it again.
                }
            }
            return _entries;
        }
    }

    public VerifiedCaller VerifyClient(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0)
            throw new EgoException(EgoErrorCode.CallerUntrusted, "Could not resolve named-pipe client PID.");

        string exePath = GetProcessImagePath(pid);
        string actualHash = ComputeFileSha256(exePath);

        if (FindEntry(GetCurrentEntries(), exePath, actualHash) is { } entry)
        {
            return new VerifiedCaller(entry.CallerId, () => GetCurrentEntries().Any(e =>
                string.Equals(e.CallerId, entry.CallerId, StringComparison.Ordinal) &&
                string.Equals(e.Path, entry.Path, StringComparison.OrdinalIgnoreCase)), string.IsNullOrWhiteSpace(entry.Path));
        }

        throw new EgoException(EgoErrorCode.CallerUntrusted, $"Untrusted caller binary: '{Path.GetFileName(exePath)}'.");
    }

    /// <summary>
    /// The entry with both the path and the hash of the program. An entry without a path, from an older or hand-made file,
    /// matches on its hash only when no full entry does, and never for roda-shell: Roda answers the questions itself.
    /// </summary>
    public static TrustedCallerEntry? FindEntry(IReadOnlyList<TrustedCallerEntry> entries, string exePath, string actualHash)
    {
        string normalizedExe = Path.GetFullPath(exePath);
        TrustedCallerEntry? withoutPath = null;

        foreach (TrustedCallerEntry entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.CallerId) || string.IsNullOrWhiteSpace(entry.Sha256))
                continue;

            bool hashMatches = string.Equals(actualHash, entry.Sha256.Trim(), StringComparison.OrdinalIgnoreCase);
            if (!hashMatches)
                continue;

            if (string.IsNullOrWhiteSpace(entry.Path))
            {
                if (!string.Equals(entry.CallerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
                    withoutPath ??= entry;
            }
            else if (string.Equals(normalizedExe, Path.GetFullPath(entry.Path), StringComparison.OrdinalIgnoreCase))
            {
                return entry;
            }
        }

        return withoutPath;
    }

    public static string ComputeFileSha256(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexStringLower(hash);
    }

    private static string GetProcessImagePath(uint pid)
    {
        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            throw new EgoException(EgoErrorCode.CallerUntrusted, "Could not open caller process to verify identity.");

        try
        {
            char[] buffer = new char[1024];
            uint size = (uint)buffer.Length;
            if (!QueryFullProcessImageNameW(handle, 0, buffer, ref size))
                throw new EgoException(EgoErrorCode.CallerUntrusted, "Could not query caller process image path.");
            return new string(buffer, 0, (int)size);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, [Out] char[] exeName, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
