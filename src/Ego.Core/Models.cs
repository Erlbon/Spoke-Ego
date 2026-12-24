using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Spoke.Ego.Core;

public static class EgoConstants
{
    public const int ProtocolVersion = 1;
    public const string RodaShellCallerId = "roda-shell";
    public const int MaxSecretIdLength = 128;

    /// <summary>Online sign-ins. No caller can read, write or delete these as secrets; only the account.* methods use them.</summary>
    public const string AccountNamespace = "account";

    public static readonly TimeSpan ReplayWindow = TimeSpan.FromSeconds(30);
}

public static partial class SecretIdValidator
{
    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{0,31}(/[a-z0-9._-]+)+\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SecretIdPattern();

    public static void Validate(string secretId)
    {
        if (string.IsNullOrWhiteSpace(secretId) || secretId.Length > EgoConstants.MaxSecretIdLength)
            throw new EgoException(EgoErrorCode.InvalidRequest, "Secret ID must be 1 to 128 characters.");

        if (secretId.Contains("..", StringComparison.Ordinal))
            throw new EgoException(EgoErrorCode.InvalidRequest, "Secret ID must not contain '..' segments.");

        if (!SecretIdPattern().IsMatch(secretId))
            throw new EgoException(EgoErrorCode.InvalidRequest, "Secret ID must have the form '<namespace>/<key>' using lowercase letters, digits, '.', '_', '-', '/'.");
    }

    public static string GetNamespace(string secretId)
    {
        Validate(secretId);
        int slash = secretId.IndexOf('/');
        return secretId[..slash];
    }

    public static void ValidateScope(string scope)
    {
        if (string.IsNullOrWhiteSpace(scope) || scope.Length > EgoConstants.MaxSecretIdLength)
            throw new EgoException(EgoErrorCode.InvalidRequest, "Scope must be 1 to 128 characters.");

        if (scope.EndsWith("/*", StringComparison.Ordinal))
        {
            string ns = scope[..^2];
            if (ns.Length == 0 || ns.Contains('/') || ns.Contains("..", StringComparison.Ordinal))
                throw new EgoException(EgoErrorCode.InvalidRequest, "Wildcard scope must be '<namespace>/*'.");
            return;
        }

        Validate(scope);
    }
}

/// <summary>Ordered from loosest to strictest. Unknown names and numbers are rejected when read from JSON.</summary>
[JsonConverter(typeof(GrantPolicyConverter))]
public enum GrantPolicy
{
    Silent,
    AskOnce,
    AskEveryTime,
    WindowsHello,
    Deny
}

internal sealed class GrantPolicyConverter() : JsonStringEnumConverter<GrantPolicy>(namingPolicy: null, allowIntegerValues: false);

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ApprovalDecision
{
    AllowOnce,
    AlwaysAllow,
    RequireWindowsHello,
    Deny
}

public enum EgoErrorCode
{
    InvalidRequest = -32602,
    CallerUntrusted = -32001,
    ReplayDetected = -32002,
    Denied = -32003,
    HelloFailed = -32004,
    NotFound = -32005,
    VersionConflict = -32006,
    PromptTimeout = -32007,
    NamespaceForbidden = -32008,
    SignInNeeded = -32009,
    NetworkFailed = -32010
}

public sealed class EgoException : Exception
{
    public EgoErrorCode ErrorCode { get; }
    public string Reason { get; }

    public EgoException(EgoErrorCode code, string message, string? reason = null)
        : base(message)
    {
        ErrorCode = code;
        Reason = reason ?? code.ToString();
    }
}

public sealed record RequestMeta(
    [property: JsonPropertyName("nonce")] string Nonce,
    [property: JsonPropertyName("ts")] DateTimeOffset Ts);

public sealed record SecretMetadata(
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("namespace")] string Namespace,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("owner_caller")] string OwnerCaller,
    [property: JsonPropertyName("profile")] string Profile,
    [property: JsonPropertyName("created_utc")] DateTimeOffset CreatedUtc,
    [property: JsonPropertyName("updated_utc")] DateTimeOffset UpdatedUtc,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("encoding")] string Encoding);

public sealed record GrantRecord(
    [property: JsonPropertyName("grant_id")] string GrantId,
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("policy"), JsonRequired] GrantPolicy Policy,
    [property: JsonPropertyName("updated_utc")] DateTimeOffset UpdatedUtc);

public sealed record AuditEntry(
    [property: JsonPropertyName("seq")] long Seq,
    [property: JsonPropertyName("ts")] DateTimeOffset Ts,
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("policy")] string Policy,
    [property: JsonPropertyName("prev_hash")] string PrevHash,
    [property: JsonPropertyName("entry_hash")] string EntryHash);

public sealed record AuditVerifyResult(
    [property: JsonPropertyName("valid")] bool Valid,
    [property: JsonPropertyName("entries_checked")] long EntriesChecked,
    [property: JsonPropertyName("first_broken_seq")] long? FirstBrokenSeq);

public sealed record PingResult(
    [property: JsonPropertyName("protocol_version")] int ProtocolVersion,
    [property: JsonPropertyName("daemon_version")] string DaemonVersion,
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("windows_hello_available")] bool WindowsHelloAvailable,
    [property: JsonPropertyName("capabilities")] string[] Capabilities);

public sealed record SecretSetRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("encoding")] string Encoding = "utf8",
    [property: JsonPropertyName("profile")] string Profile = "personal",
    [property: JsonPropertyName("expected_version")] int? ExpectedVersion = null,
    [property: JsonPropertyName("owner_caller")] string? OwnerCaller = null);

public sealed record SecretSetResult(
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("updated_utc")] DateTimeOffset UpdatedUtc);

public sealed record SecretGetRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("reason")] string? Reason = null);

public sealed record SecretGetResult(
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("encoding")] string Encoding,
    [property: JsonPropertyName("version")] int Version);

public sealed record SecretIdRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("secret_id")] string SecretId);

public sealed record SecretDeleteResult(
    [property: JsonPropertyName("deleted")] bool Deleted);

public sealed record SecretExistsResult(
    [property: JsonPropertyName("exists")] bool Exists,
    [property: JsonPropertyName("version")] int? Version);

public sealed record SecretListMetaRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("namespace")] string? Namespace = null);

public sealed record SecretListMetaResult(
    [property: JsonPropertyName("items")] SecretMetadata[] Items);

public sealed record MigrateItem(
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("encoding")] string Encoding,
    [property: JsonPropertyName("owner_caller")] string OwnerCaller,
    [property: JsonPropertyName("source")] string Source);

public sealed record MigrateBatchRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("items")] MigrateItem[] Items);

public sealed record MigrateBatchResult(
    [property: JsonPropertyName("migrated")] string[] Migrated,
    [property: JsonPropertyName("skipped_existing")] string[] SkippedExisting);

public sealed record GrantListRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("caller_id")] string? CallerId = null);

public sealed record GrantListResult(
    [property: JsonPropertyName("grants")] GrantRecord[] Grants);

public sealed record GrantSetRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("policy"), JsonRequired] GrantPolicy Policy);

public sealed record GrantRevokeRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("caller_id")] string CallerId,
    [property: JsonPropertyName("scope")] string Scope);

public sealed record GrantRevokeResult(
    [property: JsonPropertyName("revoked")] bool Revoked,
    [property: JsonPropertyName("notified_connections")] int NotifiedConnections);

public sealed record AuditTailRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("limit")] int Limit = 50,
    [property: JsonPropertyName("before_seq")] long? BeforeSeq = null);

public sealed record AuditTailResult(
    [property: JsonPropertyName("entries")] AuditEntry[] Entries);

public sealed record MetaOnlyRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta);

public sealed record AccountSetClientRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("client_secret")] string? ClientSecret = null);

public sealed record AccountSetClientResult(
    [property: JsonPropertyName("saved")] bool Saved);

public sealed record AccountSignInStartResult(
    [property: JsonPropertyName("url")] string Url);

public sealed record AccountSignInResult(
    [property: JsonPropertyName("account_id")] string AccountId,
    [property: JsonPropertyName("email")] string Email);

public sealed record AccountSignInCancelResult(
    [property: JsonPropertyName("cancelled")] bool Cancelled);

public sealed record AccountIdRequest(
    [property: JsonPropertyName("meta")] RequestMeta Meta,
    [property: JsonPropertyName("account_id")] string AccountId);

public sealed record AccountTokenResult(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("expires_utc")] DateTimeOffset ExpiresUtc);

public sealed record AccountSignOutResult(
    [property: JsonPropertyName("revoked_at_google")] bool RevokedAtGoogle);

public sealed record GrantRevokedNotification(
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("ts")] DateTimeOffset Ts);

public sealed record SecretChangedNotification(
    [property: JsonPropertyName("secret_id")] string SecretId,
    [property: JsonPropertyName("change")] string Change,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("ts")] DateTimeOffset Ts);

public interface IConsentVerifier
{
    Task<bool> IsAvailableAsync(CancellationToken ct = default);
    Task<bool> RequestConsentAsync(string message, CancellationToken ct = default);
}

public interface IApprovalPrompter
{
    Task<ApprovalDecision> PromptAsync(string callerId, string secretId, string label, string? reason, CancellationToken ct = default);
}

public interface IGrantNotificationSink
{
    Task<int> NotifyGrantRevokedAsync(string? callerId, string scope, string reason, CancellationToken ct = default);
    Task NotifySecretChangedAsync(string secretId, string ownerCaller, string change, int version, CancellationToken ct = default);
}
