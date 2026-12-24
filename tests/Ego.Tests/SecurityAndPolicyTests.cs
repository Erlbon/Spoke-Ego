using System.Security.Cryptography;
using System.Text.Json;
using Spoke.Ego.Core;
using Spoke.Ego.Daemon;

namespace Spoke.Ego.Tests;

public sealed class SecurityAndPolicyTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ego-sec-" + Guid.NewGuid().ToString("N"));
    private static readonly byte[] TestKey = new byte[32];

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
        var log = new AuditLog(auditPath, TestKey, adoptUnsealed: true);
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
        var grants = new GrantStore(Path.Combine(_tempDir, "grants.json"), TestKey, adoptUnsealed: true);
        var replay = new ReplayGuard();
        var audit = new AuditLog(Path.Combine(_tempDir, "audit.jsonl"), TestKey, adoptUnsealed: true);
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
        await service.GrantSetAsync(EgoConstants.RodaShellCallerId, new GrantSetRequest(FreshMeta(), "spoke-garrio", "garrio/history-key", GrantPolicy.WindowsHello));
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

    [Fact]
    public void AuditLog_ReportsACutOffEndAndADeletedLog_AlsoAfterRestartAndNewEntries()
    {
        string auditPath = Path.Combine(_tempDir, "audit.jsonl");
        var log = new AuditLog(auditPath, TestKey, adoptUnsealed: true);
        for (int i = 0; i < 4; i++)
            log.Append("spoke-garrio", "secret.get", "garrio/history-key", "allowed", "Silent");

        File.WriteAllLines(auditPath, File.ReadAllLines(auditPath)[..2]);
        Assert.Equal(3, log.Verify().FirstBrokenSeq);

        var restarted = new AuditLog(auditPath, TestKey, adoptUnsealed: false);
        restarted.Append("spoke-garrio", "secret.get", "garrio/history-key", "allowed", "Silent");
        Assert.Equal(3, restarted.Verify().FirstBrokenSeq);

        File.Delete(auditPath);
        File.Delete(Path.Combine(_tempDir, "audit.head.json"));
        Assert.False(new AuditLog(auditPath, TestKey, adoptUnsealed: false).Verify().Valid);
    }

    [Fact]
    public void AuditLog_StartsAfterAHalfWrittenLine_AndTheChainGoesOn()
    {
        string auditPath = Path.Combine(_tempDir, "audit.jsonl");
        new AuditLog(auditPath, TestKey, adoptUnsealed: true).Append("roda-shell", "secret.set", "garrio/history-key", "created", "owner");
        File.AppendAllText(auditPath, "{\"seq\":2,\"ts\":\"2026");

        var log = new AuditLog(auditPath, TestKey, adoptUnsealed: false);

        Assert.True(log.Verify().Valid);
        Assert.Equal("audit.repair", log.Tail()[^1].Action);
        Assert.Single(Directory.GetFiles(_tempDir, "audit.damaged-*.jsonl"));
    }

    [Fact]
    public void Grants_EditedOrWithoutAPolicy_AreDropped()
    {
        string path = Path.Combine(_tempDir, "grants.json");
        new GrantStore(path, TestKey, adoptUnsealed: true).SetGrant("spoke-quaero", "garrio/history-key", GrantPolicy.Deny);
        File.WriteAllText(path, File.ReadAllText(path).Replace("Deny", "Silent"));

        var edited = new GrantStore(path, TestKey, adoptUnsealed: false);
        Assert.True(edited.WasReset);
        Assert.Equal(GrantPolicy.Deny, edited.ResolvePolicy("spoke-quaero", "garrio/history-key", "spoke-garrio"));

        File.WriteAllText(path, """[{"grant_id":"1","caller_id":"spoke-quaero","scope":"garrio/history-key","updated_utc":"2026-12-22T00:00:00Z"}]""");
        var withoutPolicy = new GrantStore(path, TestKey, adoptUnsealed: true);
        Assert.Equal(GrantPolicy.Deny, withoutPolicy.ResolvePolicy("spoke-quaero", "garrio/history-key", "spoke-garrio"));
    }

    [Fact]
    public async Task Revoke_NeverLoosensAccess()
    {
        (EgoService service, VaultStore vault, GrantStore grants) = CreateService(new StubPrompter(ApprovalDecision.Deny));
        vault.Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");
        Task Revoke(string scope) => service.GrantRevokeAsync(EgoConstants.RodaShellCallerId, new GrantRevokeRequest(FreshMeta(), "spoke-garrio", scope));
        GrantPolicy Policy() => grants.ResolvePolicy("spoke-garrio", "garrio/history-key", "spoke-garrio");

        grants.SetGrant("spoke-garrio", "garrio/*", GrantPolicy.Silent);
        await Revoke("garrio/history-key");
        Assert.Equal(GrantPolicy.AskOnce, Policy());

        grants.SetGrant("spoke-garrio", "garrio/history-key", GrantPolicy.WindowsHello);
        await Revoke("garrio/history-key");
        Assert.Equal(GrantPolicy.WindowsHello, Policy());

        grants.SetGrant("spoke-garrio", "garrio/history-key", GrantPolicy.Silent);
        await Revoke("garrio/*");
        Assert.Equal(GrantPolicy.AskOnce, Policy());
    }

    [Fact]
    public async Task BlockSetWhileThePromptIsOpen_WinsOverAlwaysAllow()
    {
        var prompter = new StubPrompter(ApprovalDecision.AlwaysAllow);
        (EgoService service, VaultStore vault, GrantStore grants) = CreateService(prompter);
        vault.Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");
        prompter.WhileOpen = () => grants.SetGrant("spoke-garrio", "garrio/history-key", GrantPolicy.Deny);

        var ex = await Assert.ThrowsAsync<EgoException>(() =>
            service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key")));
        Assert.Equal(EgoErrorCode.Denied, ex.ErrorCode);
        Assert.Equal(GrantPolicy.Deny, grants.ResolvePolicy("spoke-garrio", "garrio/history-key", "spoke-garrio"));
    }

    [Fact]
    public async Task LooseningAWindowsHelloRule_NeedsWindowsHello()
    {
        var consent = new StubConsentVerifier(available: true, result: false);
        (EgoService service, _, GrantStore grants) = CreateService(new StubPrompter(ApprovalDecision.Deny), consent);
        grants.SetGrant("spoke-garrio", "garrio/*", GrantPolicy.WindowsHello);
        Task Set(GrantPolicy policy) => service.GrantSetAsync(EgoConstants.RodaShellCallerId,
            new GrantSetRequest(FreshMeta(), "spoke-garrio", "garrio/history-key", policy));

        Assert.Equal(EgoErrorCode.HelloFailed, (await Assert.ThrowsAsync<EgoException>(() => Set(GrantPolicy.Silent))).ErrorCode);
        await Set(GrantPolicy.Deny);
        consent.Result = true;
        await Set(GrantPolicy.Silent);
        Assert.Equal(GrantPolicy.Silent, grants.ResolvePolicy("spoke-garrio", "garrio/history-key", "spoke-garrio"));
    }

    [Fact]
    public async Task Spoke_CannotCreateSecretsInAnotherSpokesNamespace()
    {
        (EgoService service, VaultStore vault, _) = CreateService(new StubPrompter(ApprovalDecision.Deny));
        Task Create(string caller, string id) => service.SecretSetAsync(caller, new SecretSetRequest(FreshMeta(), id, "l", "v"));

        var ex = await Assert.ThrowsAsync<EgoException>(() => Create("spoke-quaero", "garrio/history-key"));
        Assert.Equal(EgoErrorCode.NamespaceForbidden, ex.ErrorCode);
        Assert.Null(vault.TryGetMetadata("garrio/history-key"));
        await Create("spoke-quaero", "quaero/connection/a");
        await Create("spoke-quadrum", "machines/a");
    }

    [Fact]
    public void Migration_RetryAfterAFailedWrite_OnlyReportsWhatIsOnDisk()
    {
        (EgoService service, VaultStore vault, _) = CreateService(new StubPrompter(ApprovalDecision.Deny));
        vault.Seal();
        MigrateBatchResult Migrate(string value) => service.MigrateBatch(EgoConstants.RodaShellCallerId, new MigrateBatchRequest(FreshMeta(),
            [new MigrateItem("garrio/history-key", "Key", value, "utf8", "spoke-garrio", "windows-credential-manager")]));

        using (new FileStream(Path.Combine(_tempDir, "vault.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.ThrowsAny<Exception>(() => Migrate("the key"));

        Assert.Single(Migrate("the key").Migrated);
        Assert.Single(Migrate("the key").Migrated);
        Assert.Single(Migrate("another key").SkippedExisting);
        Assert.Equal("the key"u8.ToArray(), vault.ReadFromDisk("garrio/history-key"));
    }

    [Fact]
    public async Task QuestionWithoutAnAnswer_IsLoggedAsTimedOut()
    {
        var prompter = new StubPrompter(ApprovalDecision.AlwaysAllow)
        {
            WhileOpen = () => throw new EgoException(EgoErrorCode.PromptTimeout, "no answer")
        };
        (EgoService service, VaultStore vault, GrantStore grants) = CreateService(prompter, protector: new PlainProtector());
        vault.Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");

        var ex = await Assert.ThrowsAsync<EgoException>(() =>
            service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key")));

        Assert.Equal(EgoErrorCode.PromptTimeout, ex.ErrorCode);
        AuditEntry entry = Assert.Single(service.AuditTail(EgoConstants.RodaShellCallerId, new AuditTailRequest(FreshMeta())).Entries);
        Assert.Equal(("spoke-garrio", "secret.get", "garrio/history-key", "timed_out"), (entry.CallerId, entry.Action, entry.SecretId, entry.Outcome));
        Assert.True(service.AuditVerify(EgoConstants.RodaShellCallerId, new MetaOnlyRequest(FreshMeta())).Valid);
        Assert.Empty(grants.List());
    }

    [Fact]
    public async Task DeletedSecret_IsToldOnlyToCallersWithAccess()
    {
        var sink = new RecordingNotificationSink();
        (EgoService service, VaultStore vault, GrantStore grants) = CreateService(new StubPrompter(ApprovalDecision.Deny), protector: new PlainProtector(), sink: sink);
        vault.Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");
        grants.SetGrant("spoke-quaero", "garrio/history-key", GrantPolicy.Silent);
        grants.SetGrant("spoke-quadrum", "garrio/*", GrantPolicy.AskOnce);
        grants.SetGrant("spoke-generalmajor", "garrio/history-key", GrantPolicy.Deny);
        grants.SetGrant("spoke-other", "garrio/account/irc/alice", GrantPolicy.Silent);

        await service.SecretDeleteAsync("spoke-garrio", new SecretIdRequest(FreshMeta(), "garrio/history-key"));

        Assert.Equal([EgoConstants.RodaShellCallerId, "spoke-garrio", "spoke-quadrum", "spoke-quaero"],
            sink.Revocations.Select(r => r.CallerId).Order(StringComparer.Ordinal));
        Assert.All(sink.Revocations, r => Assert.Equal(("garrio/history-key", "secret_deleted"), (r.Scope, r.Reason)));
    }

    [Fact]
    public void CallerEntryWithoutAPath_IsOnlyUsedWhenNoFullEntryMatches_AndNeverForRoda()
    {
        string exe = Path.Combine(_tempDir, "Garrio.exe");
        TrustedCallerEntry[] list = JsonSerializer.Deserialize<TrustedCallerEntry[]>("""
            [{"caller_id":"roda-shell","sha256":"aa"},{"caller_id":"spoke-garrio","sha256":"aa"},{"caller_id":"spoke-quaero","path":"","sha256":"bb"}]
            """)!;

        Assert.Equal("spoke-garrio", WindowsCallerVerifier.FindEntry(list, exe, "aa")?.CallerId);
        Assert.Equal("spoke-quaero", WindowsCallerVerifier.FindEntry(list, exe, "BB")?.CallerId);
        Assert.Null(WindowsCallerVerifier.FindEntry(list, exe, "cc"));

        var full = new TrustedCallerEntry("spoke-garrio", exe, "aa");
        Assert.Same(full, WindowsCallerVerifier.FindEntry([.. list, full], exe, "aa"));
        Assert.Null(WindowsCallerVerifier.FindEntry([full], Path.Combine(_tempDir, "moved", "Garrio.exe"), "aa"));
    }

    [Fact]
    public async Task CallerWithoutAPath_IsAskedEveryTime_AndTheAnswerIsNotSaved()
    {
        int questions = 0;
        var prompter = new StubPrompter(ApprovalDecision.AlwaysAllow) { WhileOpen = () => questions++ };
        (EgoService service, VaultStore vault, GrantStore grants) = CreateService(prompter, protector: new PlainProtector());
        vault.Set("garrio/history-key", "Key", "v"u8, "utf8", "spoke-garrio", "personal");
        Task Read(bool alwaysAsk) => service.SecretGetAsync("spoke-garrio", new SecretGetRequest(FreshMeta(), "garrio/history-key"), alwaysAsk: alwaysAsk);

        await Read(alwaysAsk: true);
        Assert.Empty(grants.List());

        grants.SetGrant("spoke-garrio", "garrio/history-key", GrantPolicy.Silent);
        await Read(alwaysAsk: true);
        Assert.Equal(2, questions);
        await Read(alwaysAsk: false);
        Assert.Equal(2, questions);
    }

    private (EgoService Service, VaultStore Vault, GrantStore Grants) CreateService(
        IApprovalPrompter prompter, IConsentVerifier? consent = null, IMasterKeyProtector? protector = null, RecordingNotificationSink? sink = null)
    {
        var vault = new VaultStore(Path.Combine(_tempDir, "vault.json"), protector);
        var grants = new GrantStore(Path.Combine(_tempDir, "grants.json"), TestKey, adoptUnsealed: true);
        var audit = new AuditLog(Path.Combine(_tempDir, "audit.jsonl"), TestKey, adoptUnsealed: true);
        return (new EgoService(vault, grants, new ReplayGuard(), audit, consent ?? new StubConsentVerifier(available: false, result: false),
            prompter, sink ?? new RecordingNotificationSink()), vault, grants);
    }

    /// <summary>Stands in for DPAPI, so that these tests also run where Windows is not there.</summary>
    private sealed class PlainProtector : IMasterKeyProtector
    {
        public byte[] Protect(byte[] plaintextMasterKey) => [.. plaintextMasterKey];
        public byte[] Unprotect(byte[] protectedMasterKey, int vaultFormatVersion) => [.. protectedMasterKey];
    }

    private sealed class StubConsentVerifier(bool available, bool result) : IConsentVerifier
    {
        public bool Result { get; set; } = result;
        public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(available);
        public Task<bool> RequestConsentAsync(string message, CancellationToken ct = default) => Task.FromResult(Result);
    }

    private sealed class StubPrompter(ApprovalDecision decision) : IApprovalPrompter
    {
        public Action? WhileOpen { get; set; }

        public Task<ApprovalDecision> PromptAsync(string callerId, string secretId, string label, string? reason, CancellationToken ct = default)
        {
            WhileOpen?.Invoke();
            return Task.FromResult(decision);
        }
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
