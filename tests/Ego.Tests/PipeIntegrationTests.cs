using Spoke.Ego.Client;
using Spoke.Ego.Core;
using Spoke.Ego.Daemon;

namespace Spoke.Ego.Tests;

public sealed class PipeIntegrationTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ego-pipe-" + Guid.NewGuid().ToString("N"));
    private static readonly byte[] TestKey = new byte[32];

    public PipeIntegrationTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task EndToEnd_NamedPipe_VerifiedCaller_AndLiveRevocationPush()
    {
        string pipeName = "Roda.Ego.Test." + Guid.NewGuid().ToString("N");
        string currentExe = Environment.ProcessPath!;
        string currentHash = WindowsCallerVerifier.ComputeFileSha256(currentExe);

        // Register current test runner binary as roda-shell via real WindowsCallerVerifier (3852A)
        var verifier = new WindowsCallerVerifier([
            new TrustedCallerEntry(EgoConstants.RodaShellCallerId, currentExe, currentHash)
        ]);

        var vault = new VaultStore(Path.Combine(_tempDir, "vault.json"), new DpapiMasterKeyProtector());
        var grants = new GrantStore(Path.Combine(_tempDir, "grants.json"), TestKey, adoptUnsealed: true);
        var replay = new ReplayGuard();
        var audit = new AuditLog(Path.Combine(_tempDir, "audit.jsonl"), TestKey, adoptUnsealed: true);
        var consent = new AlwaysAllowConsent();
        var prompter = new AlwaysAllowPrompter();

        EgoService? service = null;
        await using var server = new EgoPipeServer(pipeName, verifier, () => service!, () => throw new NotSupportedException());
        service = new EgoService(vault, grants, replay, audit, consent, prompter, server);
        server.Start();

        await using EgoClient client = await EgoClient.ConnectAsync(pipeName);

        // 1. Ping verifies caller identity over real Windows named pipe
        PingResult ping = await client.PingAsync();
        Assert.Equal(EgoConstants.RodaShellCallerId, ping.CallerId);
        Assert.Equal(1, ping.ProtocolVersion);

        // 2. Set & Get secret
        SecretSetResult setRes = await client.SetSecretAsync("garrio/history-key", "History Key", "pipe-secret-123");
        Assert.Equal(1, setRes.Version);

        SecretExistsResult exists = await client.SecretExistsAsync("garrio/history-key");
        Assert.True(exists.Exists);
        Assert.Equal(1, exists.Version);

        SecretGetResult getRes = await client.GetSecretAsync("garrio/history-key", "Test read");
        Assert.Equal("pipe-secret-123", getRes.Value);

        // 3. Live grant.revoked push notification delivered to connected client
        var revokedTcs = new TaskCompletionSource<GrantRevokedNotification>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.GrantRevoked += n => revokedTcs.TrySetResult(n);

        GrantRevokeResult rev = await client.RevokeGrantAsync(EgoConstants.RodaShellCallerId, "garrio/history-key");
        Assert.Equal(1, rev.NotifiedConnections);

        GrantRevokedNotification received = await revokedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("garrio/history-key", received.Scope);
        Assert.Equal("user_revoked", received.Reason);

        // 4. Audit chain verifies over RPC
        AuditVerifyResult verify = await client.VerifyAuditAsync();
        Assert.True(verify.Valid);
        Assert.True(verify.EntriesChecked >= 3);
    }

    [Fact]
    public async Task UntrustedCallerHash_IsRejectedOnConnect()
    {
        string pipeName = "Roda.Ego.Untrusted." + Guid.NewGuid().ToString("N");
        string currentExe = Environment.ProcessPath!;

        // Manifest expects a different hash than the actual test runner binary
        var verifier = new WindowsCallerVerifier([
            new TrustedCallerEntry(EgoConstants.RodaShellCallerId, currentExe, new string('0', 64))
        ]);

        var vault = new VaultStore(Path.Combine(_tempDir, "vault.json"), new DpapiMasterKeyProtector());
        var grants = new GrantStore(Path.Combine(_tempDir, "grants.json"), TestKey, adoptUnsealed: true);
        EgoService? service = null;
        await using var server = new EgoPipeServer(pipeName, verifier, () => service!, () => throw new NotSupportedException());
        service = new EgoService(vault, grants, new ReplayGuard(), new AuditLog(Path.Combine(_tempDir, "audit.jsonl"), TestKey, adoptUnsealed: true),
            new AlwaysAllowConsent(), new AlwaysAllowPrompter(), server);
        server.Start();

        await using EgoClient client = await EgoClient.ConnectAsync(pipeName);
        await Assert.ThrowsAnyAsync<Exception>(() => client.PingAsync());
    }

    [Fact]
    public async Task TryConnectAsync_ReturnsNull_WhenDaemonNotRunning()
    {
        EgoClient? client = await EgoClient.TryConnectAsync("Roda.Ego.NonExistent." + Guid.NewGuid().ToString("N"), timeoutMs: 150);
        Assert.Null(client);
    }

    [Fact]
    public async Task LiveApprovalPrompt_RoutesToConnectedRodaShell_AndUpgradesGrant()
    {
        string pipeName = "Roda.Ego.Prompt." + Guid.NewGuid().ToString("N");
        int connectCount = 0;
        var verifier = new SequenceCallerVerifier(() =>
            Interlocked.Increment(ref connectCount) <= 2 ? EgoConstants.RodaShellCallerId : "spoke-garrio");

        var vault = new VaultStore(Path.Combine(_tempDir, "vault-prompt.json"), new DpapiMasterKeyProtector());
        var grants = new GrantStore(Path.Combine(_tempDir, "grants-prompt.json"), TestKey, adoptUnsealed: true);
        EgoService? service = null;
        await using var server = new EgoPipeServer(pipeName, verifier, () => service!, () => throw new NotSupportedException());
        service = new EgoService(
            vault, grants, new ReplayGuard(), new AuditLog(Path.Combine(_tempDir, "audit-prompt.jsonl"), TestKey, adoptUnsealed: true),
            new AlwaysAllowConsent(), server, server);
        server.Start();

        await using EgoClient shell = await EgoClient.ConnectAsync(pipeName);
        int promptCalls = 0;
        shell.ApprovalPromptHandler = (caller, secretId, label, reason) =>
        {
            promptCalls++;
            Assert.Equal("spoke-garrio", caller);
            Assert.Equal("garrio/history-key", secretId);
            return Task.FromResult(ApprovalDecision.AlwaysAllow);
        };

        // Ensure shell connection is registered on server before Spoke connects
        Assert.Equal(EgoConstants.RodaShellCallerId, (await shell.PingAsync()).CallerId);
        // A Roda panel that cannot ask the person must not swallow the prompt
        await using EgoClient panel = await EgoClient.ConnectAsync(pipeName);
        await panel.PingAsync();
        await shell.SetSecretAsync("garrio/history-key", "Chat history key", "super-secret", ownerCaller: "spoke-garrio");

        await using EgoClient garrio = await EgoClient.ConnectAsync(pipeName);
        SecretGetResult first = await garrio.GetSecretAsync("garrio/history-key", "Open archive");
        Assert.Equal("super-secret", first.Value);
        Assert.Equal(1, promptCalls);

        // Second read is now Silent (no second prompt)
        SecretGetResult second = await garrio.GetSecretAsync("garrio/history-key", "Open archive again");
        Assert.Equal("super-secret", second.Value);
        Assert.Equal(1, promptCalls);

        // The client reports a denial as Ego's own error, although StreamJsonRpc uses the same code
        var denied = await Assert.ThrowsAsync<EgoException>(() => garrio.ListGrantsAsync());
        Assert.Equal(EgoErrorCode.Denied, denied.ErrorCode);

        // A second daemon must not share the pipe
        await using var secondServer = new EgoPipeServer(pipeName, verifier, () => service!, () => throw new NotSupportedException());
        Assert.ThrowsAny<Exception>(secondServer.Start);
    }

    [Fact]
    public async Task CallerManifest_ReloadsAutomaticallyWhenFileChanges()
    {
        string pipeName = "Roda.Ego.Reload." + Guid.NewGuid().ToString("N");
        string manifestPath = Path.Combine(_tempDir, "callers.json");
        File.WriteAllText(manifestPath, "[]");

        var verifier = WindowsCallerVerifier.FromManifestFile(manifestPath);
        var vault = new VaultStore(Path.Combine(_tempDir, "vault-reload.json"), new DpapiMasterKeyProtector());
        var grants = new GrantStore(Path.Combine(_tempDir, "grants-reload.json"), TestKey, adoptUnsealed: true);
        EgoService? service = null;
        await using var server = new EgoPipeServer(pipeName, verifier, () => service!, () => throw new NotSupportedException());
        service = new EgoService(
            vault, grants, new ReplayGuard(), new AuditLog(Path.Combine(_tempDir, "audit-reload.jsonl"), TestKey, adoptUnsealed: true),
            new AlwaysAllowConsent(), server, server);
        server.Start();

        // Initially untrusted
        await using (EgoClient blocked = await EgoClient.ConnectAsync(pipeName))
        {
            await Assert.ThrowsAnyAsync<Exception>(() => blocked.PingAsync());
        }

        // Update callers.json on disk without restarting daemon
        string exe = Environment.ProcessPath!;
        string hash = WindowsCallerVerifier.ComputeFileSha256(exe);
        string json = System.Text.Json.JsonSerializer.Serialize(new[]
        {
            new TrustedCallerEntry(EgoConstants.RodaShellCallerId, exe, hash)
        });
        File.WriteAllText(manifestPath, json);
        File.SetLastWriteTimeUtc(manifestPath, DateTime.UtcNow.AddSeconds(2));

        await using EgoClient allowed = await EgoClient.ConnectAsync(pipeName);
        PingResult ping = await allowed.PingAsync();
        Assert.Equal(EgoConstants.RodaShellCallerId, ping.CallerId);

        // An open connection loses its access when the caller is taken off the list, and a broken list trusts nobody
        File.WriteAllText(manifestPath, "[ broken");
        File.SetLastWriteTimeUtc(manifestPath, DateTime.UtcNow.AddSeconds(4));
        var untrusted = await Assert.ThrowsAsync<EgoException>(() => allowed.PingAsync());
        Assert.Equal(EgoErrorCode.CallerUntrusted, untrusted.ErrorCode);
    }

    private sealed class SequenceCallerVerifier(Func<string> nextCaller) : ICallerVerifier
    {
        public VerifiedCaller VerifyClient(System.IO.Pipes.NamedPipeServerStream pipe) => new(nextCaller(), () => true);
    }

    private sealed class AlwaysAllowConsent : IConsentVerifier
    {
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<bool> RequestConsentAsync(string message, CancellationToken ct = default) => Task.FromResult(true);
    }

    private sealed class AlwaysAllowPrompter : IApprovalPrompter
    {
        public Task<ApprovalDecision> PromptAsync(string callerId, string secretId, string label, string? reason, CancellationToken ct = default) =>
            Task.FromResult(ApprovalDecision.AlwaysAllow);
    }
}
