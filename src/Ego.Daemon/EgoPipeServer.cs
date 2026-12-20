using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Serialization;
using Spoke.Ego.Core;
using StreamJsonRpc;

namespace Spoke.Ego.Daemon;

/// <summary>
/// User-SID-locked local named-pipe JSON-RPC server with live grant/secret notifications
/// and interactive approval prompt routing to the connected roda-shell UI (3858A, 3862A).
/// </summary>
public sealed class EgoPipeServer : IGrantNotificationSink, IApprovalPrompter, IAsyncDisposable
{
    private readonly string _pipeName;
    private readonly ICallerVerifier _callerVerifier;
    private readonly Func<EgoService> _serviceFactory;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<Guid, ClientConnection> _connections = new();
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    public string PipeName => _pipeName;

    public EgoPipeServer(
        string pipeName,
        ICallerVerifier callerVerifier,
        Func<EgoService> serviceFactory,
        TimeProvider? time = null)
    {
        _pipeName = pipeName;
        _callerVerifier = callerVerifier;
        _serviceFactory = serviceFactory;
        _time = time ?? TimeProvider.System;
    }

    public static string GetDefaultPipeName()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? "unknown";
        return $"Roda.Ego.{sid}";
    }

    public void Start()
    {
        if (_cts is not null)
            throw new InvalidOperationException("Server is already running.");

        _cts = new CancellationTokenSource();
        NamedPipeServerStream firstPipe = CreateSecurePipeStream(_pipeName);
        _acceptLoop = Task.Run(() => AcceptLoopAsync(firstPipe, _cts.Token));
    }

    private async Task AcceptLoopAsync(NamedPipeServerStream? pendingPipe, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe = pendingPipe ?? CreateSecurePipeStream(_pipeName);
            pendingPipe = null;
            try
            {
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            _ = Task.Run(() => HandleConnectionAsync(pipe, ct), CancellationToken.None);
        }
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        Guid connId = Guid.NewGuid();
        JsonRpc? rpc = null;
        try
        {
            string callerId = _callerVerifier.VerifyClient(pipe);
            var formatter = new SystemTextJsonFormatter();
            var handler = new HeaderDelimitedMessageHandler(pipe, pipe, formatter);
            rpc = new JsonRpc(handler, new EgoRpcTarget(_serviceFactory(), callerId));

            var connection = new ClientConnection(connId, callerId, rpc);
            _connections[connId] = connection;

            rpc.StartListening();
            using CancellationTokenRegistration reg = ct.Register(() => rpc.Dispose());
            await rpc.Completion.ConfigureAwait(false);
        }
        catch (EgoException)
        {
            // Untrusted caller rejected cleanly by closing pipe.
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        finally
        {
            _connections.TryRemove(connId, out _);
            rpc?.Dispose();
            await pipe.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async Task<int> NotifyGrantRevokedAsync(string? callerId, string scope, string reason, CancellationToken ct = default)
    {
        var payload = new GrantRevokedNotification(scope, reason, _time.GetUtcNow());
        int notified = 0;

        foreach (ClientConnection conn in _connections.Values)
        {
            if (callerId is not null && !string.Equals(conn.CallerId, callerId, StringComparison.Ordinal))
                continue;

            try
            {
                await conn.Rpc.NotifyWithParameterObjectAsync("grant.revoked", payload).ConfigureAwait(false);
                notified++;
            }
            catch
            {
                // Connection closing; ignore.
            }
        }

        return notified;
    }

    public async Task NotifySecretChangedAsync(string secretId, string ownerCaller, string change, int version, CancellationToken ct = default)
    {
        var payload = new SecretChangedNotification(secretId, change, version, _time.GetUtcNow());

        foreach (ClientConnection conn in _connections.Values)
        {
            if (!string.Equals(conn.CallerId, ownerCaller, StringComparison.Ordinal) &&
                !string.Equals(conn.CallerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
                continue;

            try
            {
                await conn.Rpc.NotifyWithParameterObjectAsync("secret.changed", payload).ConfigureAwait(false);
            }
            catch
            {
                // Connection closing; ignore.
            }
        }
    }

    public async Task<ApprovalDecision> PromptAsync(
        string callerId,
        string secretId,
        string label,
        string? reason,
        CancellationToken ct = default)
    {
        ClientConnection? shell = _connections.Values.FirstOrDefault(
            c => string.Equals(c.CallerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal));
        if (shell is null)
            return ApprovalDecision.Deny;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(60));

        try
        {
            var req = new ApprovalPromptRequest(callerId, secretId, label, reason);
            ApprovalPromptResponse? res = await shell.Rpc.InvokeWithParameterObjectAsync<ApprovalPromptResponse>(
                "approval.prompt", req, timeoutCts.Token).ConfigureAwait(false);

            if (res is not null && Enum.TryParse<ApprovalDecision>(res.Decision, ignoreCase: true, out ApprovalDecision parsed))
                return parsed;

            return ApprovalDecision.Deny;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new EgoException(EgoErrorCode.PromptTimeout, "Approval prompt timed out with no user response.");
        }
        catch
        {
            return ApprovalDecision.Deny;
        }
    }

    private sealed record ApprovalPromptRequest(
        [property: JsonPropertyName("caller_id")] string CallerId,
        [property: JsonPropertyName("secret_id")] string SecretId,
        [property: JsonPropertyName("label")] string Label,
        [property: JsonPropertyName("reason")] string? Reason);

    private sealed record ApprovalPromptResponse(
        [property: JsonPropertyName("decision")] string Decision);

    private static NamedPipeServerStream CreateSecurePipeStream(string pipeName)
    {
        var security = new PipeSecurity();
        SecurityIdentifier? userSid = WindowsIdentity.GetCurrent().User;
        if (userSid is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                userSid,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 65536,
            outBufferSize: 65536,
            security);
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            if (_acceptLoop is not null)
            {
                try { await _acceptLoop.ConfigureAwait(false); } catch { }
            }
            _cts.Dispose();
            _cts = null;
        }

        foreach (ClientConnection conn in _connections.Values)
            conn.Rpc.Dispose();
        _connections.Clear();
    }

    private sealed record ClientConnection(Guid Id, string CallerId, JsonRpc Rpc);
}
