using Spoke.Ego.Core;
using Windows.Security.Credentials.UI;

namespace Spoke.Ego.Daemon;

/// <summary>
/// Windows Hello user consent via UserConsentVerifier (3851A).
/// </summary>
public sealed class WindowsHelloConsentVerifier : IConsentVerifier
{
    public async Task<bool> IsAvailableAsync(CancellationToken ct = default)
    {
        try
        {
            UserConsentVerifierAvailability availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability == UserConsentVerifierAvailability.Available;
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> RequestConsentAsync(string message, CancellationToken ct = default)
    {
        try
        {
            UserConsentVerificationResult result = await UserConsentVerifier.RequestVerificationAsync(message);
            return result == UserConsentVerificationResult.Verified;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Default headless prompter used when no interactive Ego UI prompter is attached yet:
/// safely denies AskOnce/AskEveryTime requests rather than silently granting them.
/// </summary>
public sealed class DenyByDefaultPrompter : IApprovalPrompter
{
    public Task<ApprovalDecision> PromptAsync(string callerId, string secretId, string label, string? reason, CancellationToken ct = default) =>
        Task.FromResult(ApprovalDecision.Deny);
}
