using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using Spoke.Ego.Core;
using Spoke.Ego.Daemon;

namespace Spoke.Ego.Tests;

public sealed class GoogleAccountsTests : IDisposable
{
    private const string Shell = EgoConstants.RodaShellCallerId;
    private const string AccountId = "account/google/1234567890";
    private const string AllScopes = "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/calendar.calendarlist.readonly https://www.googleapis.com/auth/calendar.events.readonly";

    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "ego-google-" + Guid.NewGuid().ToString("N"));
    private readonly VaultStore _vault;
    private readonly AuditLog _audit;
    private readonly ReplayGuard _replay = new();
    private readonly FakeGoogle _google = new();
    private readonly GoogleAccounts _accounts;

    public GoogleAccountsTests()
    {
        Directory.CreateDirectory(_tempDir);
        _vault = new VaultStore(Path.Combine(_tempDir, "vault.json"), new DpapiMasterKeyProtector());
        _audit = new AuditLog(Path.Combine(_tempDir, "audit.jsonl"), new byte[32], adoptUnsealed: true);
        _accounts = new GoogleAccounts(_vault, _replay, _audit, new NoNotifications(), new HttpClient(_google));
        _accounts.SetClient(Shell, new AccountSetClientRequest(Meta(), "test-client", "test-client-secret"));
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);

    [Fact]
    public async Task SignIn_KeepsTheRefreshTokenInTheVault_AndGivesOutOnlyAccessTokens()
    {
        AccountSignInResult result = await SignInAsync();

        Assert.Equal(new AccountSignInResult(AccountId, "someone@example.com"), result);
        Assert.Equal("refresh-1", Encoding.UTF8.GetString(_vault.Get(AccountId).Plaintext));
        Assert.Equal("access-1", (await _accounts.GetTokenAsync(Shell, new AccountIdRequest(Meta(), AccountId))).AccessToken);
        Assert.DoesNotContain("refresh-1", File.ReadAllText(Path.Combine(_tempDir, "vault.json")) + File.ReadAllText(Path.Combine(_tempDir, "audit.jsonl")));

        var service = new EgoService(_vault, new GrantStore(Path.Combine(_tempDir, "grants.json"), new byte[32], adoptUnsealed: true),
            _replay, _audit, null!, null!, new NoNotifications());
        EgoException read = await Assert.ThrowsAsync<EgoException>(() => service.SecretGetAsync(Shell, new SecretGetRequest(Meta(), AccountId, null)));
        Assert.Equal(EgoErrorCode.Denied, read.ErrorCode);
    }

    [Fact]
    public async Task SignIn_IgnoresAnAnswerWithTheWrongState()
    {
        var query = StartSignIn();
        Task<AccountSignInResult> finish = _accounts.FinishSignInAsync(Shell, new MetaOnlyRequest(Meta()));

        using var browser = new HttpClient();
        HttpResponseMessage forged = await browser.GetAsync($"{query["redirect_uri"]}?state=forged&code=attacker");
        Assert.Equal(HttpStatusCode.NotFound, forged.StatusCode);
        Assert.False(finish.IsCompleted);

        await browser.GetAsync($"{query["redirect_uri"]}?state={query["state"]}&code=code-1");
        Assert.Equal(AccountId, (await finish).AccountId);
    }

    [Fact]
    public async Task SignIn_WithoutTheCalendarPermission_IsRefusedAndRevoked()
    {
        _google.Scope = "openid https://www.googleapis.com/auth/userinfo.email";

        EgoException refused = await Assert.ThrowsAsync<EgoException>(SignInAsync);

        Assert.Equal(EgoErrorCode.Denied, refused.ErrorCode);
        Assert.Equal(["refresh-1"], _google.Revoked);
        Assert.Null(_vault.TryGetMetadata(AccountId));
    }

    [Fact]
    public async Task SignOut_RevokesAtGoogle_AndForgetsTheAccountEvenOffline()
    {
        await SignInAsync();
        Assert.True((await _accounts.SignOutAsync(Shell, new AccountIdRequest(Meta(), AccountId))).RevokedAtGoogle);
        Assert.Equal(["refresh-1"], _google.Revoked);
        Assert.Null(_vault.TryGetMetadata(AccountId));

        await SignInAsync();
        _google.Offline = true;
        Assert.False((await _accounts.SignOutAsync(Shell, new AccountIdRequest(Meta(), AccountId))).RevokedAtGoogle);
        Assert.Null(_vault.TryGetMetadata(AccountId));
    }

    [Fact]
    public async Task OtherSecretsNeverReachGoogle_AndOtherCallersNeverGetAToken()
    {
        _vault.Set("garrio/history-key", "Chat history key", "chat-secret"u8, "utf8", "spoke-garrio", "personal");
        await SignInAsync();
        _google.Sent.Clear();

        await Assert.ThrowsAsync<EgoException>(() => _accounts.SignOutAsync(Shell, new AccountIdRequest(Meta(), "garrio/history-key")));
        await Assert.ThrowsAsync<EgoException>(() => _accounts.GetTokenAsync(Shell, new AccountIdRequest(Meta(), "garrio/history-key")));
        await Assert.ThrowsAsync<EgoException>(() => _accounts.GetTokenAsync("spoke-garrio", new AccountIdRequest(Meta(), AccountId)));

        Assert.Empty(_google.Sent);
        Assert.NotNull(_vault.TryGetMetadata("garrio/history-key"));
    }

    [Fact]
    public async Task Token_SaysSignInNeeded_WhenGoogleHasDroppedTheSignIn()
    {
        _google.ExpiresIn = 0;
        await SignInAsync();
        _google.RefuseRefresh = true;

        EgoException gone = await Assert.ThrowsAsync<EgoException>(() => _accounts.GetTokenAsync(Shell, new AccountIdRequest(Meta(), AccountId)));

        Assert.Equal(EgoErrorCode.SignInNeeded, gone.ErrorCode);
        Assert.NotNull(_vault.TryGetMetadata(AccountId));
    }

    private System.Collections.Specialized.NameValueCollection StartSignIn()
    {
        AccountSignInStartResult start = _accounts.StartSignIn(Shell, new MetaOnlyRequest(Meta()));
        var query = HttpUtility.ParseQueryString(new Uri(start.Url).Query);
        _google.Challenge = query["code_challenge"];
        return query;
    }

    private async Task<AccountSignInResult> SignInAsync()
    {
        var query = StartSignIn();
        using var browser = new HttpClient();
        await browser.GetAsync($"{query["redirect_uri"]}?state={query["state"]}&code=code-1");
        return await _accounts.FinishSignInAsync(Shell, new MetaOnlyRequest(Meta()));
    }

    private static RequestMeta Meta() => new(Guid.NewGuid().ToString("N"), DateTimeOffset.UtcNow);

    private sealed class FakeGoogle : HttpMessageHandler
    {
        public string? Challenge { get; set; }
        public string Scope { get; set; } = AllScopes;
        public int ExpiresIn { get; set; } = 3599;
        public bool Offline { get; set; }
        public bool RefuseRefresh { get; set; }
        public List<string> Revoked { get; } = [];
        public List<string> Sent { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string body = await request.Content!.ReadAsStringAsync(ct);
            Sent.Add(body);
            if (Offline)
                throw new HttpRequestException("offline");

            var form = HttpUtility.ParseQueryString(body);
            if (request.RequestUri!.AbsolutePath == "/revoke")
            {
                Revoked.Add(form["token"]!);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            Assert.Equal("test-client", form["client_id"]);
            Assert.Equal("test-client-secret", form["client_secret"]);
            if (form["grant_type"] == "authorization_code")
            {
                Assert.Equal("code-1", form["code"]);
                Assert.Equal(Challenge, Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]!))));
            }
            else if (RefuseRefresh)
            {
                return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":"invalid_grant"}""") };
            }

            string idToken = "head." + Base64Url.EncodeToString("""{"sub":"1234567890","email":"someone@example.com"}"""u8) + ".signature";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"access_token":"access-1","expires_in":{{ExpiresIn}},"refresh_token":"refresh-1","scope":"{{Scope}}","id_token":"{{idToken}}"}""")
            };
        }
    }

    private sealed class NoNotifications : IGrantNotificationSink
    {
        public Task<int> NotifyGrantRevokedAsync(string? callerId, string scope, string reason, CancellationToken ct = default) => Task.FromResult(0);
        public Task NotifySecretChangedAsync(string secretId, string ownerCaller, string change, int version, CancellationToken ct = default) => Task.CompletedTask;
    }
}
