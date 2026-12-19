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

public interface ICallerVerifier
{
    string VerifyClient(NamedPipeServerStream pipe);
}

/// <summary>
/// Resolves the connected named-pipe client PID -> full executable path -> SHA-256 hash
/// and verifies it against the trusted callers manifest (3852A).
/// </summary>
public sealed class WindowsCallerVerifier : ICallerVerifier
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private readonly IReadOnlyList<TrustedCallerEntry> _entries;

    public WindowsCallerVerifier(IReadOnlyList<TrustedCallerEntry> entries)
    {
        _entries = entries ?? [];
    }

    public static WindowsCallerVerifier FromManifestFile(string manifestPath)
    {
        if (!File.Exists(manifestPath))
            return new WindowsCallerVerifier([]);

        TrustedCallerEntry[] entries = JsonSerializer.Deserialize<TrustedCallerEntry[]>(File.ReadAllBytes(manifestPath)) ?? [];
        return new WindowsCallerVerifier(entries);
    }

    public string VerifyClient(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0)
            throw new EgoException(EgoErrorCode.CallerUntrusted, "Could not resolve named-pipe client PID.");

        string exePath = GetProcessImagePath(pid);
        string actualHash = ComputeFileSha256(exePath);
        string normalizedExe = Path.GetFullPath(exePath);

        foreach (TrustedCallerEntry entry in _entries)
        {
            if (string.IsNullOrWhiteSpace(entry.CallerId) || string.IsNullOrWhiteSpace(entry.Sha256))
                continue;

            bool hashMatches = string.Equals(actualHash, entry.Sha256.Trim(), StringComparison.OrdinalIgnoreCase);
            if (!hashMatches)
                continue;

            if (!string.IsNullOrWhiteSpace(entry.Path))
            {
                string expectedPath = Path.GetFullPath(entry.Path);
                if (!string.Equals(normalizedExe, expectedPath, StringComparison.OrdinalIgnoreCase))
                    continue;
            }

            return entry.CallerId;
        }

        throw new EgoException(EgoErrorCode.CallerUntrusted, $"Untrusted caller binary: '{Path.GetFileName(exePath)}'.");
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
