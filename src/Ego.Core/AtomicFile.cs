using System.Security.AccessControl;
using System.Security.Principal;

namespace Spoke.Ego.Core;

internal static class AtomicFile
{
    public static void WriteAllBytesUserOnly(string path, byte[] data)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            EnsureUserOnlyDirectory(dir);

        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }

            ApplyCurrentUserOnlyAcl(tmp);
            MoveOver(tmp, path);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { /* best-effort cleanup */ }
            }
        }
    }

    /// <summary>Copies the file next to itself as "name.suffix.ext".</summary>
    public static void KeepCopy(string path, string suffix) =>
        File.Copy(path, Path.ChangeExtension(path, suffix + Path.GetExtension(path)), overwrite: true);

    // A backup or antivirus program that has the target open blocks the replace for a moment.
    private static void MoveOver(string source, string target)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                File.Move(source, target, overwrite: true);
                return;
            }
            catch (Exception ex) when (attempt < 5 && ex is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(50);
            }
        }
    }

    public static void EnsureUserOnlyDirectory(string directoryPath)
    {
        if (!Directory.Exists(directoryPath))
            Directory.CreateDirectory(directoryPath);

        try
        {
            var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null) return;

            var dirInfo = new DirectoryInfo(directoryPath);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                identity.User,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch (PlatformNotSupportedException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void ApplyCurrentUserOnlyAcl(string filePath)
    {
        try
        {
            var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null) return;

            var fileInfo = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                identity.User,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch (PlatformNotSupportedException) { }
        catch (UnauthorizedAccessException) { }
    }
}
