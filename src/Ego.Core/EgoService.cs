using System.Security.Cryptography;
using System.Text;

namespace Spoke.Ego.Core;

/// <summary>
/// Core Spoke-Ego service implementing the v1 RPC contract (docs/INTERFACE.md).
/// </summary>
public sealed class EgoService
{
    private static readonly string[] Capabilities = ["vault", "grants", "audit", "migrate", "accounts"];

    private readonly VaultStore _vault;
    private readonly GrantStore _grants;
    private readonly ReplayGuard _replay;
    private readonly AuditLog _audit;
    private readonly IConsentVerifier _consent;
    private readonly IApprovalPrompter _prompter;
    private readonly IGrantNotificationSink _notifications;
    private readonly Dictionary<string, long> _rejections = new(StringComparer.Ordinal);

    public EgoService(
        VaultStore vault,
        GrantStore grants,
        ReplayGuard replay,
        AuditLog audit,
        IConsentVerifier consent,
        IApprovalPrompter prompter,
        IGrantNotificationSink notifications)
    {
        _vault = vault;
        _grants = grants;
        _replay = replay;
        _audit = audit;
        _consent = consent;
        _prompter = prompter;
        _notifications = notifications;
    }

    public async Task<PingResult> PingAsync(string callerId, MetaOnlyRequest request, CancellationToken ct = default)
    {
        _replay.ValidateAndRecord(request?.Meta);
        bool helloAvailable = await _consent.IsAvailableAsync(ct).ConfigureAwait(false);
        return new PingResult(EgoConstants.ProtocolVersion, typeof(EgoService).Assembly.GetName().Version!.ToString(3), callerId, helloAvailable, Capabilities);
    }

    public async Task<SecretSetResult> SecretSetAsync(string callerId, SecretSetRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);
        RefuseAccounts(callerId, "secret.set", request.SecretId);

        SecretMetadata? existing = _vault.TryGetMetadata(request.SecretId);
        bool isShell = string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal);

        if (existing is not null && !isShell && !string.Equals(existing.OwnerCaller, callerId, StringComparison.Ordinal))
        {
            _audit.Append(callerId, "secret.set", request.SecretId, "denied", "owner-mismatch");
            throw new EgoException(EgoErrorCode.NamespaceForbidden, $"Caller '{callerId}' cannot overwrite secret '{request.SecretId}'.");
        }

        if (existing is null && !isShell && !OwnsNamespace(callerId, SecretIdValidator.GetNamespace(request.SecretId)))
        {
            _audit.Append(callerId, "secret.set", request.SecretId, "denied", "namespace");
            throw new EgoException(EgoErrorCode.NamespaceForbidden, $"Caller '{callerId}' cannot create secret '{request.SecretId}'.");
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

    /// <param name="alwaysAsk">True for a caller that the list of trusted programs does not name fully: no standing permission counts.</param>
    public async Task<SecretGetResult> SecretGetAsync(string callerId, SecretGetRequest request, CancellationToken ct = default, bool alwaysAsk = false)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        SecretIdValidator.Validate(request.SecretId);
        RefuseAccounts(callerId, "secret.get", request.SecretId);

        SecretMetadata? meta = _vault.TryGetMetadata(request.SecretId);
        if (meta is null)
        {
            _audit.Append(callerId, "secret.get", request.SecretId, "not_found", "none");
            throw new EgoException(EgoErrorCode.NotFound, $"Secret '{request.SecretId}' not found.");
        }

        GrantPolicy policy = _grants.ResolvePolicy(callerId, request.SecretId, meta.OwnerCaller);
        if (alwaysAsk && policy < GrantPolicy.AskEveryTime)
            policy = GrantPolicy.AskEveryTime;

        bool helloPassed = false;

        switch (policy)
        {
            default:
            case GrantPolicy.Deny:
                _audit.Append(callerId, "secret.get", request.SecretId, "denied", policy.ToString());
                throw new EgoException(EgoErrorCode.Denied, $"Caller '{callerId}' is denied access to '{request.SecretId}'.");

            case GrantPolicy.WindowsHello:
                helloPassed = await _consent.RequestConsentAsync(
                    $"Allow {callerId} to read '{meta.Label}'?", ct).ConfigureAwait(false);
                if (!helloPassed)
                {
                    _audit.Append(callerId, "secret.get", request.SecretId, "hello_failed", policy.ToString());
                    throw new EgoException(EgoErrorCode.HelloFailed, "Windows Hello verification failed or was cancelled.");
                }
                break;

            case GrantPolicy.AskOnce:
            case GrantPolicy.AskEveryTime:
                ApprovalDecision decision;
                try
                {
                    decision = await _prompter.PromptAsync(
                        callerId, request.SecretId, meta.Label, request.Reason, ct).ConfigureAwait(false);
                }
                catch (EgoException ex) when (ex.ErrorCode == EgoErrorCode.PromptTimeout)
                {
                    _audit.Append(callerId, "secret.get", request.SecretId, "timed_out", policy.ToString());
                    throw;
                }

                if (decision == ApprovalDecision.Deny)
                {
                    _audit.Append(callerId, "secret.get", request.SecretId, "denied", policy.ToString());
                    throw new EgoException(EgoErrorCode.Denied, $"User denied '{callerId}' access to '{request.SecretId}'.");
                }

                if (decision == ApprovalDecision.RequireWindowsHello)
                {
                    helloPassed = await _consent.RequestConsentAsync($"Allow {callerId} to read '{meta.Label}'?", ct).ConfigureAwait(false);
                    if (!helloPassed)
                    {
                        _audit.Append(callerId, "secret.get", request.SecretId, "hello_failed", GrantPolicy.WindowsHello.ToString());
                        throw new EgoException(EgoErrorCode.HelloFailed, "Windows Hello verification failed or was cancelled.");
                    }
                }

                if (decision != ApprovalDecision.AllowOnce && !alwaysAsk)
                {
                    GrantPolicy answer = decision == ApprovalDecision.AlwaysAllow ? GrantPolicy.Silent : GrantPolicy.WindowsHello;
                    if (_grants.TryAnswerPrompt(callerId, request.SecretId, meta.OwnerCaller, policy, answer))
                        _audit.Append(callerId, "grant.set", request.SecretId, "prompt", answer.ToString());
                }
                break;

            case GrantPolicy.Silent:
                break;
        }

        // The person may have tightened or revoked access while the question was on screen.
        GrantPolicy now = _grants.ResolvePolicy(callerId, request.SecretId, meta.OwnerCaller);
        if (now == GrantPolicy.Deny || now == GrantPolicy.WindowsHello && !helloPassed)
        {
            _audit.Append(callerId, "secret.get", request.SecretId, "denied", now.ToString());
            throw new EgoException(EgoErrorCode.Denied, $"Access to '{request.SecretId}' was changed while asking.");
        }

        SecretMetadata resolvedMeta;
        byte[] plaintext;
        try
        {
            (resolvedMeta, plaintext) = _vault.Get(request.SecretId);
        }
        catch (CryptographicException)
        {
            _audit.Append(callerId, "secret.get", request.SecretId, "decrypt_failed", policy.ToString());
            throw;
        }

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
        RefuseAccounts(callerId, "secret.delete", request.SecretId);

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
            // Read before the grants go: only these callers may know that the secret existed.
            string[] readers = _grants.List()
                .Select(g => g.CallerId)
                .Where(c => _grants.ResolvePolicy(c, request.SecretId, existing.OwnerCaller) != GrantPolicy.Deny)
                .Append(existing.OwnerCaller)
                .Append(EgoConstants.RodaShellCallerId)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            _grants.RemoveGrantsForSecret(request.SecretId);
            _audit.Append(callerId, "secret.delete", request.SecretId, "deleted", "owner");
            foreach (string reader in readers)
                await _notifications.NotifyGrantRevokedAsync(reader, request.SecretId, "secret_deleted", ct).ConfigureAwait(false);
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
            RefuseAccounts(callerId, "secret.migrate", item.SecretId);
            byte[] plaintext = DecodeSecret(item.Value, item.Encoding);
            try
            {
                if (_vault.TryGetMetadata(item.SecretId) is not null)
                {
                    // Same value: an earlier batch stopped before it could report this item as migrated.
                    (IsOnDisk(item.SecretId, plaintext) ? migrated : skipped).Add(item.SecretId);
                    continue;
                }

                _vault.Set(item.SecretId, item.Label, plaintext, item.Encoding, item.OwnerCaller, "personal");

                // Read back from the file before reporting migrated (THREAT-MODEL T9, 3855A).
                if (!IsOnDisk(item.SecretId, plaintext))
                    throw new InvalidOperationException($"Migration verification failed for '{item.SecretId}'.");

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

    private bool IsOnDisk(string secretId, byte[] expected)
    {
        byte[] stored = _vault.ReadFromDisk(secretId);
        try
        {
            return CryptographicOperations.FixedTimeEquals(expected, stored);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(stored);
        }
    }

    public GrantListResult GrantList(string callerId, GrantListRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.list");
        return new GrantListResult(_grants.List(request.CallerId));
    }

    public async Task<GrantRecord> GrantSetAsync(string callerId, GrantSetRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.set");
        SecretIdValidator.ValidateScope(request.Scope);

        // Switching Windows Hello on needs a PC that has it; switching it off needs the person themself.
        bool allowed = request.Policy == GrantPolicy.WindowsHello
            ? await _consent.IsAvailableAsync(ct).ConfigureAwait(false)
            : request.Policy == GrantPolicy.Deny || !_grants.RequiresHello(request.Scope) ||
              await _consent.RequestConsentAsync($"Let {request.CallerId} read '{request.Scope}' without Windows Hello?", ct).ConfigureAwait(false);
        if (!allowed)
        {
            _audit.Append(callerId, "grant.set", request.Scope, "hello_failed", request.Policy.ToString());
            throw new EgoException(EgoErrorCode.HelloFailed, "Windows Hello verification failed, was cancelled or is not set up.");
        }

        GrantRecord record = _grants.SetGrant(request.CallerId, request.Scope, request.Policy);
        _audit.Append(callerId, "grant.set", request.Scope, request.CallerId, request.Policy.ToString());
        return record;
    }

    public async Task<GrantRevokeResult> GrantRevokeAsync(string callerId, GrantRevokeRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        _replay.ValidateAndRecord(request.Meta);
        RequireShell(callerId, "grant.revoke");

        bool removed = _grants.RevokeGrant(request.CallerId, request.Scope, OwnsScope(request.CallerId, request.Scope));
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

    /// <summary>Logs a rejected connection, once a minute at most per reason: a program may retry in a tight loop.</summary>
    public void RecordRejectedCaller(string reason)
    {
        long now = Environment.TickCount64;
        lock (_rejections)
        {
            if (_rejections.TryGetValue(reason, out long last) && now - last < 60_000)
                return;
            _rejections[reason] = now;
        }
        _audit.Append("unknown", "connect", "*", "denied", reason);
    }

    private bool OwnsScope(string callerId, string scope)
    {
        if (string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
            return true;

        return scope.EndsWith("/*", StringComparison.Ordinal)
            ? _vault.ListMetadata(scope[..^2]).Any(m => string.Equals(m.OwnerCaller, callerId, StringComparison.Ordinal))
            : string.Equals(_vault.TryGetMetadata(scope)?.OwnerCaller, callerId, StringComparison.Ordinal);
    }

    /// <summary>A Spoke creates secrets only in the namespace with its own name; Machines (Quadrum) also has "machines".</summary>
    private static bool OwnsNamespace(string callerId, string ns) =>
        string.Equals(callerId, "spoke-" + ns, StringComparison.Ordinal) ||
        callerId == "spoke-quadrum" && ns == "machines";

    private void RefuseAccounts(string callerId, string action, string secretId)
    {
        if (SecretIdValidator.GetNamespace(secretId) == EgoConstants.AccountNamespace)
        {
            _audit.Append(callerId, action, secretId, "denied", "account");
            throw new EgoException(EgoErrorCode.Denied, "A sign-in never leaves Ego; use the account methods.");
        }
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
