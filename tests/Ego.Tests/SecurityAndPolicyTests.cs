using System.Security.Cryptography;
using System.Text.Json;
using Spoke.Ego.Core;

namespace Spoke.Ego.Tests;

public sealed class SecurityAndPolicyTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ego-sec-" + Guid.NewGuid().ToString("N"));

    public SecurityAndPolicyTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static RequestMeta FreshMeta(DateTimeOffset? ts = null) =>
        new(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), ts ?? DateTimeOffset.UtcNow);

    [Fact]
    public void ReplayGuard_RejectsDuplicateNonceAndStaleTimestamp()
    {
        var guard = new ReplayGuard();
        RequestMeta meta = FreshMeta();

        guard.ValidateAndRecord(meta);

        var dupEx = Assert.Throws<EgoException>(() => guard.ValidateAndRecord(meta));
        Assert.Equal(EgoErrorCode.ReplayDetected, dupEx.ErrorCode);

        var staleEx = Assert.Throws<EgoException>(() => guard.ValidateAndRecord(FreshMeta(DateTimeOffset.UtcNow.AddMinutes(-2))));
        Assert.Equal(EgoErrorCode.ReplayDetected, staleEx.ErrorCode);

        var badNonceEx = Assert.Throws<EgoException>(() => guard.ValidateAndRecord(new RequestMeta("not-hex", DateTimeOffset.UtcNow)));
        Assert.Equal(EgoErrorCode.ReplayDetected, badNonceEx.ErrorCode);
    }

    [Fact]
    public void AuditLog_DetectsTamperedAndDeletedEntries()
    {
        string auditPath = Path.Combine(_tempDir, "audit.jsonl");
        var log = new AuditLog(auditPath);
        log.Append("spoke-garrio", "secret.set", "garrio/history-key", "created", "owner");
        log.Append("spoke-garrio", "secret.get", "garrio/history-key", "allowed", "Silent");
        log.Append("roda-shell", "grant.revoke", "garrio/history-key", "revoked", "spoke-garrio");

        AuditVerifyResult ok = log.Verify();
        Assert.True(ok.Valid);
        Assert.Equal(3, ok.EntriesChecked);

        // Tamper with entry #2 outcome on disk
        string[] lines = File.ReadAllLines(auditPath);
        lines[1] = lines[1].Replace("\"allowed\"", "\"denied\"", StringComparison.Ordinal);
        File.WriteAllLines(auditPath, lines);

        AuditVerifyResult tampered = log.Verify();
        Assert.False(tampered.Valid);
        Assert.Equal(2, tampered.FirstBrokenSeq);

        // Delete entry #1
        File.WriteAllLines(auditPath, lines[1..]);
        AuditVerifyResult deleted = log.Verify();
        Assert.False(deleted.Valid);
        Assert.Equal(1, deleted.FirstBrokenSeq);
    }

    [Fact]
    public async Task EgoService_EnforcesCrossCallerIsolation_WindowsHello_AndMigration()
    {
        var vault = new VaultStore(Path.Combine(_tempDir, "vault.json"), new DpapiMasterKeyProtector());
        var grants = new GrantStore(Path.Combine(_tempDir, "grants.json"));
        var replay = new ReplayGuard();
        var audit = new AuditLog(Path.Combine(_tempDir, "audit.jsonl"));
        var consent = new StubConsentVerifier(available: true, result: false);
        var prompter = new StubPrompter(ApprovalDecision.AlwaysAllow);
        var sink = new RecordingNotificationSink();

        var service = new EgoService(vault, grants, replay, audit, consent, prompter, sink);

        // Migrate Garrio's interim secret from roda-shell (3855A + 3858A)
        MigrateBatchResult mig = service.MigrateBatch(EgoConstants.RodaShellCallerId, new MigrateBatchRequest(
            FreshMeta(),
            [
                new MigrateItem("garrio/history-key", "Chat history key", "my-garrio-key", "utf8", "spoke-garrio", "windows-credential-manager")
            ]));

        Assert.Equal(["garrio/history-key"], mig.Migrated);
        Assert.Empty(mig.SkippedExisting);

        // Owning Spoke (spoke-garrio) gets silent access immediately after migration
        SecretGetResult garrioRead = await service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key"));
        Assert.Equal("my-garrio-key", garrioRead.Value);

        // Another Spoke (spoke-quaero) is denied access to Garrio's secret
        var crossEx = await Assert.ThrowsAsync<EgoException>(() =>
            service.SecretGetAsync("spoke-quaero", new SecretGetRequest(FreshMeta(), "garrio/history-key")));
        Assert.Equal(EgoErrorCode.Denied, crossEx.ErrorCode);

        // Upgrade Garrio's grant to WindowsHello -> fails when consent returns false, succeeds when true
        service.GrantSet(EgoConstants.RodaShellCallerId, new GrantSetRequest(FreshMeta(), "spoke-garrio", "garrio/history-key", GrantPolicy.WindowsHello));
        var helloEx = await Assert.ThrowsAsync<EgoException>(() =>
            service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key")));
        Assert.Equal(EgoErrorCode.HelloFailed, helloEx.ErrorCode);

        consent.Result = true;
        SecretGetResult afterHello = await service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key"));
        Assert.Equal("my-garrio-key", afterHello.Value);

        // Revoking grant notifies sink
        await service.GrantRevokeAsync(EgoConstants.RodaShellCallerId, new GrantRevokeRequest(FreshMeta(), "spoke-garrio", "garrio/history-key"));
        Assert.Single(sink.Revocations);
        Assert.Equal("garrio/history-key", sink.Revocations[0].Scope);

        // Audit chain remains valid and never contains secret value
        AuditVerifyResult verified = service.AuditVerify(EgoConstants.RodaShellCallerId, new MetaOnlyRequest(FreshMeta()));
        Assert.True(verified.Valid);
        string rawAudit = File.ReadAllText(Path.Combine(_tempDir, "audit.jsonl"));
        Assert.DoesNotContain("my-garrio-key", rawAudit);
    }

    private sealed class StubConsentVerifier(bool available, bool result) : IConsentVerifier
    {
        public bool Result { get; set; } = result;
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(available);
        public Task<bool> RequestConsentAsync(string message, CancellationToken ct = default) => Task.FromResult(Result);
    }

    private sealed class StubPrompter(ApprovalDecision decision) : IApprovalPrompter
    {
        public Task<ApprovalDecision> PromptAsync(string callerId, string secretId, string label, string? reason, CancellationToken ct = default) =>
            Task.FromResult(decision);
    }

    private sealed class RecordingNotificationSink : IGrantNotificationSink
    {
        public List<(string? CallerId, string Scope, string Reason)> Revocations { get; } = [];

        public Task<int> NotifyGrantRevokedAsync(string? callerId, string scope, string reason, CancellationToken ct = default)
        {
            Revocations.Add((callerId, scope, reason));
            return Task.FromResult(1);
        }

        public Task NotifySecretChangedAsync(string secretId, string ownerCaller, string change, int version, CancellationToken ct = default) =>
            Task.CompletedTask;
    }
}
