using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Serialization;
using Spoke.Ego.Core;
using StreamJsonRpc;
using StreamJsonRpc.Protocol;

namespace Spoke.Ego.Client;

/// <summary>
/// Named-pipe JSON-RPC client for Spoke-Ego (INTERFACE.md).
/// Generates fresh nonces/timestamps per call and exposes live grant.revoked / secret.changed events.
/// </summary>
public sealed class EgoClient : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly JsonRpc _rpc;
    private readonly TimeProvider _time;

    public event Action<GrantRevokedNotification>? GrantRevoked;
    public event Action<SecretChangedNotification>? SecretChanged;
    public Func<string, string, string, string?, Task<ApprovalDecision>>? ApprovalPromptHandler { get; set; }

    private EgoClient(NamedPipeClientStream pipe, TimeProvider time)
    {
        _pipe = pipe;
        _time = time;
        var formatter = new SystemTextJsonFormatter();
        var handler = new HeaderDelimitedMessageHandler(pipe, pipe, formatter);
        _rpc = new JsonRpc(handler, new NotificationReceiver(this));
        _rpc.StartListening();
    }

    public static string GetDefaultPipeName()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? "unknown";
        return $"Roda.Ego.{sid}";
    }

    public static async Task<EgoClient> ConnectAsync(
        string? pipeName = null,
        int timeoutMs = 2000,
        TimeProvider? time = null,
        CancellationToken ct = default)
    {
        string targetPipe = string.IsNullOrWhiteSpace(pipeName) ? GetDefaultPipeName() : pipeName;
        var pipe = new NamedPipeClientStream(
            ".",
            targetPipe,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(timeoutMs, ct).ConfigureAwait(false);
            return new EgoClient(pipe, time ?? TimeProvider.System);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Graceful connect: returns null when Spoke-Ego is not running or unavailable.
    /// </summary>
    public static async Task<EgoClient?> TryConnectAsync(
        string? pipeName = null,
        int timeoutMs = 500,
        TimeProvider? time = null,
        CancellationToken ct = default)
    {
        try
        {
            return await ConnectAsync(pipeName, timeoutMs, time, ct).ConfigureAwait(false);
        }
        catch (TimeoutException) { return null; }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    public Task<PingResult> PingAsync(CancellationToken ct = default) =>
        InvokeAsync<PingResult>("ego.ping", new MetaOnlyRequest(NewMeta()), ct);

    public Task<SecretSetResult> SetSecretAsync(
        string secretId,
        string label,
        string value,
        string encoding = "utf8",
        string profile = "personal",
        int? expectedVersion = null,
        string? ownerCaller = null,
        CancellationToken ct = default) =>
        InvokeAsync<SecretSetResult>("secret.set",
            new SecretSetRequest(NewMeta(), secretId, label, value, encoding, profile, expectedVersion, ownerCaller), ct);

    public Task<SecretGetResult> GetSecretAsync(string secretId, string? reason = null, CancellationToken ct = default) =>
        InvokeAsync<SecretGetResult>("secret.get", new SecretGetRequest(NewMeta(), secretId, reason), ct);

    public Task<SecretDeleteResult> DeleteSecretAsync(string secretId, CancellationToken ct = default) =>
        InvokeAsync<SecretDeleteResult>("secret.delete", new SecretIdRequest(NewMeta(), secretId), ct);

    public Task<SecretExistsResult> SecretExistsAsync(string secretId, CancellationToken ct = default) =>
        InvokeAsync<SecretExistsResult>("secret.exists", new SecretIdRequest(NewMeta(), secretId), ct);

    public Task<SecretListMetaResult> ListSecretsMetaAsync(string? namespaceFilter = null, CancellationToken ct = default) =>
        InvokeAsync<SecretListMetaResult>("secret.list_meta", new SecretListMetaRequest(NewMeta(), namespaceFilter), ct);

    public Task<MigrateBatchResult> MigrateBatchAsync(MigrateItem[] items, CancellationToken ct = default) =>
        InvokeAsync<MigrateBatchResult>("secret.migrate_batch", new MigrateBatchRequest(NewMeta(), items), ct);

    public Task<GrantListResult> ListGrantsAsync(string? callerId = null, CancellationToken ct = default) =>
        InvokeAsync<GrantListResult>("grant.list", new GrantListRequest(NewMeta(), callerId), ct);

    public Task<GrantRecord> SetGrantAsync(string callerId, string scope, GrantPolicy policy, CancellationToken ct = default) =>
        InvokeAsync<GrantRecord>("grant.set", new GrantSetRequest(NewMeta(), callerId, scope, policy), ct);

    public Task<GrantRevokeResult> RevokeGrantAsync(string callerId, string scope, CancellationToken ct = default) =>
        InvokeAsync<GrantRevokeResult>("grant.revoke", new GrantRevokeRequest(NewMeta(), callerId, scope), ct);

    public Task<AuditTailResult> TailAuditAsync(int limit = 50, long? beforeSeq = null, CancellationToken ct = default) =>
        InvokeAsync<AuditTailResult>("audit.tail", new AuditTailRequest(NewMeta(), limit, beforeSeq), ct);

    public Task<AuditVerifyResult> VerifyAuditAsync(CancellationToken ct = default) =>
        InvokeAsync<AuditVerifyResult>("audit.verify", new MetaOnlyRequest(NewMeta()), ct);

    private async Task<T> InvokeAsync<T>(string method, object argument, CancellationToken ct)
    {
        try
        {
            return await _rpc.InvokeWithParameterObjectAsync<T>(method, argument, ct).ConfigureAwait(false);
        }
        // StreamJsonRpc gives some of Ego's codes (-32003, -32602) a meaning and an exception type of its own.
        catch (RemoteRpcException ex) when (ex.ErrorCode is { } code && Enum.IsDefined((EgoErrorCode)code))
        {
            throw new EgoException((EgoErrorCode)code, ex.Message);
        }
    }

    private RequestMeta NewMeta()
    {
        byte[] nonceBytes = RandomNumberGenerator.GetBytes(16);
        return new RequestMeta(Convert.ToHexStringLower(nonceBytes), _time.GetUtcNow());
    }

    public async ValueTask DisposeAsync()
    {
        _rpc.Dispose();
        await _pipe.DisposeAsync().ConfigureAwait(false);
    }

    private sealed class NotificationReceiver(EgoClient owner)
    {
        [JsonRpcMethod("grant.revoked", UseSingleObjectParameterDeserialization = true)]
        public void OnGrantRevoked(GrantRevokedNotification notification) =>
            owner.GrantRevoked?.Invoke(notification);

        [JsonRpcMethod("secret.changed", UseSingleObjectParameterDeserialization = true)]
        public void OnSecretChanged(SecretChangedNotification notification) =>
            owner.SecretChanged?.Invoke(notification);

        [JsonRpcMethod("approval.prompt", UseSingleObjectParameterDeserialization = true)]
        public async Task<ApprovalPromptResponse> OnApprovalPromptAsync(ApprovalPromptRequest request)
        {
            if (owner.ApprovalPromptHandler is null)
                throw new LocalRpcException("This connection cannot ask the person.") { ErrorCode = (int)JsonRpcErrorCode.MethodNotFound };

            ApprovalDecision decision = await owner.ApprovalPromptHandler(
                request.CallerId, request.SecretId, request.Label, request.Reason).ConfigureAwait(false);
            return new ApprovalPromptResponse(decision.ToString());
        }
    }

    private sealed record ApprovalPromptRequest(
        [property: JsonPropertyName("caller_id")] string CallerId,
        [property: JsonPropertyName("secret_id")] string SecretId,
        [property: JsonPropertyName("label")] string Label,
        [property: JsonPropertyName("reason")] string? Reason);

    private sealed record ApprovalPromptResponse(
        [property: JsonPropertyName("decision")] string Decision);
}
