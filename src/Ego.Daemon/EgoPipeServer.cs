using System.Collections.Concurrent;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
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
    private readonly Func<GoogleAccounts> _accountsFactory;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<Guid, ClientConnection> _connections = new();
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    public string PipeName => _pipeName;

    public EgoPipeServer(
        string pipeName,
        ICallerVerifier callerVerifier,
        Func<EgoService> serviceFactory,
        Func<GoogleAccounts> accountsFactory,
        TimeProvider? time = null)
    {
        _pipeName = pipeName;
        _callerVerifier = callerVerifier;
        _serviceFactory = serviceFactory;
        _accountsFactory = accountsFactory;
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

        // Fails when another daemon, or another program, already has the pipe name.
        NamedPipeServerStream firstPipe = CreateSecurePipeStream(_pipeName, isFirst: true);
        _cts = new CancellationTokenSource();
        _acceptLoop = Task.Run(() => AcceptLoopAsync(firstPipe, _cts.Token));
    }

    private async Task AcceptLoopAsync(NamedPipeServerStream? pendingPipe, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe = pendingPipe ?? CreateSecurePipeStream(_pipeName, isFirst: false);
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
            VerifiedCaller caller;
            try
            {
                caller = _callerVerifier.VerifyClient(pipe);
            }
            catch (EgoException ex)
            {
                _serviceFactory().RecordRejectedCaller(ex.Message);
                throw;
            }

            var formatter = new SystemTextJsonFormatter();
            var handler = new HeaderDelimitedMessageHandler(pipe, pipe, formatter);
            rpc = new JsonRpc(handler, new EgoRpcTarget(_serviceFactory(), _accountsFactory, caller));

            var connection = new ClientConnection(_time.GetTimestamp(), caller, rpc);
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
            if (callerId is not null && !string.Equals(conn.Caller.CallerId, callerId, StringComparison.Ordinal))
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
            if (!string.Equals(conn.Caller.CallerId, ownerCaller, StringComparison.Ordinal) &&
                !string.Equals(conn.Caller.CallerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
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
        // Oldest first: Roda's main connection opens before the short-lived ones of its panels.
        ClientConnection[] shells = _connections.Values
            .Where(c => string.Equals(c.Caller.CallerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal) && c.Caller.IsStillTrusted())
            .OrderBy(c => c.ConnectedAt)
            .ToArray();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(60));

        var req = new ApprovalPromptRequest(callerId, secretId, label, reason);
        foreach (ClientConnection shell in shells)
        {
            try
            {
                ApprovalPromptResponse res = await shell.Rpc.InvokeWithParameterObjectAsync<ApprovalPromptResponse>(
                    "approval.prompt", req, timeoutCts.Token).WaitAsync(timeoutCts.Token).ConfigureAwait(false);   // the token alone only asks the other side to stop
                return Enum.GetNames<ApprovalDecision>().Contains(res.Decision)
                    ? Enum.Parse<ApprovalDecision>(res.Decision)
                    : ApprovalDecision.Deny;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new EgoException(EgoErrorCode.PromptTimeout, "Approval prompt timed out with no user response.");
            }
            catch (Exception ex) when (ex is RemoteMethodNotFoundException or ConnectionLostException or ObjectDisposedException)
            {
                // This connection cannot ask the person: try the next one.
            }
            catch
            {
                return ApprovalDecision.Deny;
            }
        }

        return ApprovalDecision.Deny;
    }

    private sealed record ApprovalPromptRequest(
        [property: JsonPropertyName("caller_id")] string CallerId,
        [property: JsonPropertyName("secret_id")] string SecretId,
        [property: JsonPropertyName("label")] string Label,
        [property: JsonPropertyName("reason")] string? Reason);

    private sealed record ApprovalPromptResponse(
        [property: JsonPropertyName("decision")] string Decision);

    // Created through the Windows API because .NET cannot set PIPE_REJECT_REMOTE_CLIENTS. A deny rule for network logons
    // is not enough: an SMB connection from this PC to itself keeps the user's own logon.
    private static NamedPipeServerStream CreateSecurePipeStream(string pipeName, bool isFirst)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            WindowsIdentity.GetCurrent().User!,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        GCHandle descriptor = GCHandle.Alloc(security.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = descriptor.AddrOfPinnedObject()
            };
            SafePipeHandle handle = CreateNamedPipeW(
                @"\\.\pipe\" + pipeName,
                PipeAccessDuplex | FileFlagOverlapped | (isFirst ? FileFlagFirstPipeInstance : 0),
                PipeRejectRemoteClients,
                PipeUnlimitedInstances,
                65536,
                65536,
                0,
                ref attributes);
            if (handle.IsInvalid)
                throw new IOException($"Could not create pipe '{pipeName}'.", new Win32Exception());

            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
        }
        finally
        {
            descriptor.Free();
        }
    }

    private const uint PipeAccessDuplex = 0x3;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint PipeRejectRemoteClients = 0x8;
    private const uint PipeUnlimitedInstances = 255;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateNamedPipeW(
        string name, uint openMode, uint pipeMode, uint maxInstances, uint outBufferSize, uint inBufferSize, uint defaultTimeout, ref SecurityAttributes attributes);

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

    private sealed record ClientConnection(long ConnectedAt, VerifiedCaller Caller, JsonRpc Rpc);
}
