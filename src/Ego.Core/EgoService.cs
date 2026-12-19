using System.Security.Cryptography;
using System.Text;

namespace Spoke.Ego.Core;

/// <summary>
/// Core Spoke-Ego service implementing the v1 RPC contract (docs/INTERFACE.md).
/// </summary>
public sealed class EgoService
{
    private static readonly string[] Capabilities = ["vault", "grants", "audit", "migrate"];

    private readonly VaultStore _vault;
    private readonly GrantStore _grants;
    private readonly ReplayGuard _replay;
    private readonly AuditLog _audit;
    private readonly IConsentVerifier _consent;
    private readonly IApprovalPrompter _prompter;
    private readonly IGrantNotificationSink _notifications;
    private readonly string _daemonVersion;

    public EgoService(
        VaultStore vault,
        GrantStore grants,
        ReplayGuard replay,
        AuditLog audit,
        IConsentVerifier consent,
        IApprovalPrompter prompter,
        IGrantNotificationSink notifications,
        string daemonVersion = "0.1.0")
    {
        _vault = vault;
        _grants = grants;
        _replay = replay;
        _audit = audit;
        _consent = consent;
        _prompter = prompter;
        _notifications = notifications;
        _daemonVersion = daemonVersion;
    }

    public async Task<PingResult> PingAsync(string callerId, MetaOnlyRequest request, CancellationToken ct = default)
    {
        _replay.ValidateAndRecord(request?.Meta);
        bool helloAvailable = await _consent.IsAvailableAsync(ct).ConfigureAwait(false);
        return new PingResult(EgoConstants.ProtocolVersion, _daemonVersion, callerId, helloAvailable, Capabilities);
    }

    public async Task<SecretSetResult> SecretSetAsync(string callerId, SecretSetRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);

        SecretMetadata? existing = _vault.TryGetMetadata(request.SecretId);
        bool isShell = string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal);

        if (existing is not null && !isShell && !string.Equals(existing.OwnerCaller, callerId, StringComparison.Ordinal))
        {
            _audit.Append(callerId, "secret.set", request.SecretId, "denied", "owner-mismatch");
            throw new EgoException(EgoErrorCode.NamespaceForbidden, $"Caller '{callerId}' cannot overwrite secret '{request.SecretId}'.");
        }

        string ownerCaller = isShell && !string.IsNullOrWhiteSpace(request.OwnerCaller)
            ? request.OwnerCaller
            : existing?.OwnerCaller ?? callerId;

        byte[] plaintext = DecodeSecret(request.Value, request.Encoding);
        SecretMetadata meta;
        try
        {
            meta = _vault.Set(
                request.SecretId,
                request.Label,
                plaintext,
                request.Encoding,
                ownerCaller,
                request.Profile,
                request.ExpectedVersion);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        string change = existing is null ? "created" : "updated";
        _audit.Append(callerId, "secret.set", request.SecretId, change, "owner");
        await _notifications.NotifySecretChangedAsync(request.SecretId, ownerCaller, change, meta.Version, ct).ConfigureAwait(false);
        return new SecretSetResult(meta.SecretId, meta.Version, meta.UpdatedUtc);
    }

    public async Task<SecretGetResult> SecretGetAsync(string callerId, SecretGetRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);

        SecretMetadata? meta = _vault.TryGetMetadata(request.SecretId);
        if (meta is null)
        {
            _audit.Append(callerId, "secret.get", request.SecretId, "not_found", "none");
            throw new EgoException(EgoErrorCode.NotFound, $"Secret '{request.SecretId}' not found.");
        }

        GrantPolicy policy = _grants.ResolvePolicy(callerId, request.SecretId, meta.OwnerCaller);

        switch (policy)
        {
            case GrantPolicy.Deny:
                _audit.Append(callerId, "secret.get", request.SecretId, "denied", policy.ToString());
                throw new EgoException(EgoErrorCode.Denied, $"Caller '{callerId}' is denied access to '{request.SecretId}'.");

            case GrantPolicy.WindowsHello:
                bool consented = await _consent.RequestConsentAsync(
                    $"Allow {callerId} to read '{meta.Label}'?", ct).ConfigureAwait(false);
                if (!consented)
                {
                    _audit.Append(callerId, "secret.get", request.SecretId, "hello_failed", policy.ToString());
                    throw new EgoException(EgoErrorCode.HelloFailed, "Windows Hello verification failed or was cancelled.");
                }
                break;

            case GrantPolicy.AskOnce:
            case GrantPolicy.AskEveryTime:
                ApprovalDecision decision = await _prompter.PromptAsync(
                    callerId, request.SecretId, meta.Label, request.Reason, ct).ConfigureAwait(false);

                if (decision == ApprovalDecision.Deny)
                {
                    _audit.Append(callerId, "secret.get", request.SecretId, "denied", policy.ToString());
                    throw new EgoException(EgoErrorCode.Denied, $"User denied '{callerId}' access to '{request.SecretId}'.");
                }

                if (decision == ApprovalDecision.AlwaysAllow)
                {
                    _grants.SetGrant(callerId, request.SecretId, GrantPolicy.Silent);
                }
                else if (decision == ApprovalDecision.RequireWindowsHello)
                {
                    _grants.SetGrant(callerId, request.SecretId, GrantPolicy.WindowsHello);
                    bool ok = await _consent.RequestConsentAsync($"Allow {callerId} to read '{meta.Label}'?", ct).ConfigureAwait(false);
                    if (!ok)
                    {
                        _audit.Append(callerId, "secret.get", request.SecretId, "hello_failed", GrantPolicy.WindowsHello.ToString());
                        throw new EgoException(EgoErrorCode.HelloFailed, "Windows Hello verification failed or was cancelled.");
                    }
                }
                break;

            case GrantPolicy.Silent:
                break;
        }

        (SecretMetadata resolvedMeta, byte[] plaintext) = _vault.Get(request.SecretId);
        try
        {
            string encoded = EncodeSecret(plaintext, resolvedMeta.Encoding);
            _audit.Append(callerId, "secret.get", request.SecretId, "allowed", policy.ToString());
            return new SecretGetResult(resolvedMeta.SecretId, encoded, resolvedMeta.Encoding, resolvedMeta.Version);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public async Task<SecretDeleteResult> SecretDeleteAsync(string callerId, SecretIdRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);

        SecretMetadata? existing = _vault.TryGetMetadata(request.SecretId);
        if (existing is null)
            return new SecretDeleteResult(false);

        bool isShell = string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal);
        if (!isShell && !string.Equals(existing.OwnerCaller, callerId, StringComparison.Ordinal))
        {
            _audit.Append(callerId, "secret.delete", request.SecretId, "denied", "owner-mismatch");
            throw new EgoException(EgoErrorCode.NamespaceForbidden, $"Caller '{callerId}' cannot delete secret '{request.SecretId}'.");
        }

        bool deleted = _vault.Delete(request.SecretId);
        if (deleted)
        {
            _grants.RemoveGrantsForSecret(request.SecretId);
            _audit.Append(callerId, "secret.delete", request.SecretId, "deleted", "owner");
            await _notifications.NotifyGrantRevokedAsync(null, request.SecretId, "secret_deleted", ct).ConfigureAwait(false);
            await _notifications.NotifySecretChangedAsync(request.SecretId, existing.OwnerCaller, "deleted", existing.Version, ct).ConfigureAwait(false);
        }
        return new SecretDeleteResult(deleted);
    }

    public SecretExistsResult SecretExists(string callerId, SecretIdRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);

        SecretMetadata? meta = _vault.TryGetMetadata(request.SecretId);
        if (meta is null)
            return new SecretExistsResult(false, null);

        bool isShell = string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal);
        if (!isShell && !string.Equals(meta.OwnerCaller, callerId, StringComparison.Ordinal) &&
            _grants.ResolvePolicy(callerId, request.SecretId, meta.OwnerCaller) == GrantPolicy.Deny)
        {
            return new SecretExistsResult(false, null);
        }

        return new SecretExistsResult(true, meta.Version);
    }

    public SecretListMetaResult SecretListMeta(string callerId, SecretListMetaRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);

        bool isShell = string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal);
        SecretMetadata[] all = _vault.ListMetadata(request.Namespace);

        if (isShell)
            return new SecretListMetaResult(all);

        SecretMetadata[] visible = all
            .Where(m => string.Equals(m.OwnerCaller, callerId, StringComparison.Ordinal) ||
                        _grants.HasReadAccessToNamespace(callerId, m.Namespace))
            .ToArray();
        return new SecretListMetaResult(visible);
    }

    public MigrateBatchResult MigrateBatch(string callerId, MigrateBatchRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "secret.migrate_batch");

        var migrated = new List<string>();
        var skipped = new List<string>();

        foreach (MigrateItem item in request.Items ?? [])
        {
            SecretIdValidator.Validate(item.SecretId);
            if (_vault.TryGetMetadata(item.SecretId) is not null)
            {
                skipped.Add(item.SecretId);
                continue;
            }

            byte[] plaintext = DecodeSecret(item.Value, item.Encoding);
            byte[] expectedHash = SHA256.HashData(plaintext);
            try
            {
                _vault.Set(item.SecretId, item.Label, plaintext, item.Encoding, item.OwnerCaller, "personal");

                // Read back and verify hash before reporting migrated (THREAT-MODEL T9, 3855A).
                (_, byte[] readBack) = _vault.Get(item.SecretId);
                try
                {
                    byte[] actualHash = SHA256.HashData(readBack);
                    if (!CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
                        throw new InvalidOperationException($"Migration verification failed for '{item.SecretId}'.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(readBack);
                }

                // Auto-grant owning Spoke so migrated secrets keep working without nagging (3858A).
                _grants.SetGrant(item.OwnerCaller, item.SecretId, GrantPolicy.Silent);
                _audit.Append(callerId, "secret.migrate", item.SecretId, "migrated", $"owner={item.OwnerCaller};source={item.Source}");
                migrated.Add(item.SecretId);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        return new MigrateBatchResult(migrated.ToArray(), skipped.ToArray());
    }

    public GrantListResult GrantList(string callerId, GrantListRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.list");
        return new GrantListResult(_grants.List(request.CallerId));
    }

    public GrantRecord GrantSet(string callerId, GrantSetRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.set");

        GrantRecord record = _grants.SetGrant(request.CallerId, request.Scope, request.Policy);
        _audit.Append(callerId, "grant.set", request.Scope, request.CallerId, request.Policy.ToString());
        return record;
    }

    public async Task<GrantRevokeResult> GrantRevokeAsync(string callerId, GrantRevokeRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.revoke");

        bool removed = _grants.RevokeGrant(request.CallerId, request.Scope);
        int notified = await _notifications.NotifyGrantRevokedAsync(request.CallerId, request.Scope, "user_revoked", ct).ConfigureAwait(false);
        _audit.Append(callerId, "grant.revoke", request.Scope, removed ? "revoked" : "not_found", request.CallerId);
        return new GrantRevokeResult(removed, notified);
    }

    public AuditTailResult AuditTail(string callerId, AuditTailRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "audit.tail");
        return new AuditTailResult(_audit.Tail(request.Limit, request.BeforeSeq));
    }

    public AuditVerifyResult AuditVerify(string callerId, MetaOnlyRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "audit.verify");
        return _audit.Verify();
    }

    private void RequireShell(string callerId, string action)
    {
        if (!string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
        {
            _audit.Append(callerId, action, "*", "denied", "shell-only");
            throw new EgoException(EgoErrorCode.Denied, $"Action '{action}' is restricted to '{EgoConstants.RodaShellCallerId}'.");
        }
    }

    private static byte[] DecodeSecret(string value, string encoding)
    {
        if (string.IsNullOrEmpty(value))
            throw new EgoException(EgoErrorCode.InvalidRequest, "Secret value must not be empty.");

        if (string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase))
        {
            try { return Convert.FromBase64String(value); }
            catch (FormatException) { throw new EgoException(EgoErrorCode.InvalidRequest, "Secret value is not valid base64."); }
        }

        if (string.Equals(encoding, "utf8", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(encoding))
            return Encoding.UTF8.GetBytes(value);

        throw new EgoException(EgoErrorCode.InvalidRequest, $"Unsupported encoding '{encoding}'.");
    }

    private static string EncodeSecret(byte[] plaintext, string encoding) =>
        string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToBase64String(plaintext)
            : Encoding.UTF8.GetString(plaintext);
}
