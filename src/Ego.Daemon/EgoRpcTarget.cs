using Spoke.Ego.Core;
using StreamJsonRpc;

namespace Spoke.Ego.Daemon;

/// <summary>
/// Per-connection JSON-RPC target bound to the verified callerId (INTERFACE.md section 4).
/// </summary>
public sealed class EgoRpcTarget
{
    private readonly EgoService _service;
    private readonly string _callerId;
    private readonly Func<bool> _isStillTrusted;
    private readonly bool _alwaysAsk;

    public EgoRpcTarget(EgoService service, VerifiedCaller caller)
    {
        _service = service;
        _callerId = caller.CallerId;
        _isStillTrusted = caller.IsStillTrusted;
        _alwaysAsk = caller.AlwaysAsk;
    }

    [JsonRpcMethod("ego.ping", UseSingleObjectParameterDeserialization = true)]
    public Task<PingResult> PingAsync(MetaOnlyRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.PingAsync(_callerId, request, ct));

    [JsonRpcMethod("secret.set", UseSingleObjectParameterDeserialization = true)]
    public Task<SecretSetResult> SecretSetAsync(SecretSetRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.SecretSetAsync(_callerId, request, ct));

    [JsonRpcMethod("secret.get", UseSingleObjectParameterDeserialization = true)]
    public Task<SecretGetResult> SecretGetAsync(SecretGetRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.SecretGetAsync(_callerId, request, ct, _alwaysAsk));

    [JsonRpcMethod("secret.delete", UseSingleObjectParameterDeserialization = true)]
    public Task<SecretDeleteResult> SecretDeleteAsync(SecretIdRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.SecretDeleteAsync(_callerId, request, ct));

    [JsonRpcMethod("secret.exists", UseSingleObjectParameterDeserialization = true)]
    public Task<SecretExistsResult> SecretExistsAsync(SecretIdRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.SecretExists(_callerId, request)));

    [JsonRpcMethod("secret.list_meta", UseSingleObjectParameterDeserialization = true)]
    public Task<SecretListMetaResult> SecretListMetaAsync(SecretListMetaRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.SecretListMeta(_callerId, request)));

    [JsonRpcMethod("secret.migrate_batch", UseSingleObjectParameterDeserialization = true)]
    public Task<MigrateBatchResult> MigrateBatchAsync(MigrateBatchRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.MigrateBatch(_callerId, request)));

    [JsonRpcMethod("grant.list", UseSingleObjectParameterDeserialization = true)]
    public Task<GrantListResult> GrantListAsync(GrantListRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.GrantList(_callerId, request)));

    [JsonRpcMethod("grant.set", UseSingleObjectParameterDeserialization = true)]
    public Task<GrantRecord> GrantSetAsync(GrantSetRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.GrantSetAsync(_callerId, request, ct));

    [JsonRpcMethod("grant.revoke", UseSingleObjectParameterDeserialization = true)]
    public Task<GrantRevokeResult> GrantRevokeAsync(GrantRevokeRequest request, CancellationToken ct) =>
        ExecuteAsync(() => _service.GrantRevokeAsync(_callerId, request, ct));

    [JsonRpcMethod("audit.tail", UseSingleObjectParameterDeserialization = true)]
    public Task<AuditTailResult> AuditTailAsync(AuditTailRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.AuditTail(_callerId, request)));

    [JsonRpcMethod("audit.verify", UseSingleObjectParameterDeserialization = true)]
    public Task<AuditVerifyResult> AuditVerifyAsync(MetaOnlyRequest request) =>
        ExecuteAsync(() => Task.FromResult(_service.AuditVerify(_callerId, request)));

    private async Task<T> ExecuteAsync<T>(Func<Task<T>> action)
    {
        try
        {
            if (!_isStillTrusted())
                throw new EgoException(EgoErrorCode.CallerUntrusted, $"Caller '{_callerId}' is no longer trusted.");

            return await action().ConfigureAwait(false);
        }
        catch (EgoException ex)
        {
            throw new LocalRpcException(ex.Message)
            {
                ErrorCode = (int)ex.ErrorCode,
                ErrorData = new { reason = ex.Reason }
            };
        }
    }
}
