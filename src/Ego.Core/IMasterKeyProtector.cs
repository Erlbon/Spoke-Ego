using System.Security.Cryptography;
using System.Text;

namespace Spoke.Ego.Core;

public interface IMasterKeyProtector
{
    byte[] Protect(byte[] plaintextMasterKey);
    byte[] Unprotect(byte[] protectedMasterKey, int vaultFormatVersion);
}

/// <summary>
/// Protects the vault master key under the current Windows user login using DPAPI (3851A).
/// </summary>
public sealed class DpapiMasterKeyProtector : IMasterKeyProtector
{
    // The entropy names the vault format, so a sealed v2 vault relabelled as v1 to skip its seal cannot be opened.
    private static byte[] Entropy(int vaultFormatVersion) => Encoding.UTF8.GetBytes($"Spoke-Ego.MasterKey.v{vaultFormatVersion}");

    public byte[] Protect(byte[] plaintextMasterKey)
    {
        ArgumentNullException.ThrowIfNull(plaintextMasterKey);
        return ProtectedData.Protect(plaintextMasterKey, Entropy(VaultStore.FormatVersion), DataProtectionScope.CurrentUser);
    }

    public byte[] Unprotect(byte[] protectedMasterKey, int vaultFormatVersion)
    {
        ArgumentNullException.ThrowIfNull(protectedMasterKey);
        return ProtectedData.Unprotect(protectedMasterKey, Entropy(vaultFormatVersion), DataProtectionScope.CurrentUser);
    }
}
