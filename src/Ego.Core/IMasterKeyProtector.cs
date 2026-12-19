using System.Security.Cryptography;
using System.Text;

namespace Spoke.Ego.Core;

public interface IMasterKeyProtector
{
    byte[] Protect(byte[] plaintextMasterKey);
    byte[] Unprotect(byte[] protectedMasterKey);
}

/// <summary>
/// Protects the vault master key under the current Windows user login using DPAPI (3851A).
/// </summary>
public sealed class DpapiMasterKeyProtector : IMasterKeyProtector
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Spoke-Ego.MasterKey.v1");

    public byte[] Protect(byte[] plaintextMasterKey)
    {
        ArgumentNullException.ThrowIfNull(plaintextMasterKey);
        return ProtectedData.Protect(plaintextMasterKey, Entropy, DataProtectionScope.CurrentUser);
    }

    public byte[] Unprotect(byte[] protectedMasterKey)
    {
        ArgumentNullException.ThrowIfNull(protectedMasterKey);
        return ProtectedData.Unprotect(protectedMasterKey, Entropy, DataProtectionScope.CurrentUser);
    }
}
