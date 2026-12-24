using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Spoke.Ego.Core;

namespace Spoke.Ego.Daemon;

/// <summary>
/// Google sign-in (INTERFACE.md section 4.5): OAuth 2.0 with PKCE in the person's own browser. The refresh token stays
/// in the vault; Roda gets access tokens that last about an hour.
/// </summary>
public sealed class GoogleAccounts(
    VaultStore vault,
    ReplayGuard replay,
    AuditLog audit,
    IGrantNotificationSink notifications,
    HttpClient http)
{
    private const string ClientSecretId = EgoConstants.AccountNamespace + "/google-client";
    private const string AccountPrefix = EgoConstants.AccountNamespace + "/google/";
    private const string TokenEndpoint = "https://oauth2.googleapis.com/token";
    private const string RevokeEndpoint = "https://oauth2.googleapis.com/revoke";

    private static readonly string[] CalendarScopes =
    [
        "https://www.googleapis.com/auth/calendar.calendarlist.readonly",
        "https://www.googleapis.com/auth/calendar.events.readonly"
    ];

    private readonly ConcurrentDictionary<string, AccountTokenResult> _accessTokens = new(StringComparer.Ordinal);
    private PendingSignIn? _pending;

    public AccountSetClientResult SetClient(string callerId, AccountSetClientRequest request)
    {
        Admit(callerId, request.Meta, "account.set_client");
        if (string.IsNullOrWhiteSpace(request.ClientId))
            throw new EgoException(EgoErrorCode.InvalidRequest, "The client id must not be empty.");

        vault.Set(ClientSecretId, "Google registration", JsonSerializer.SerializeToUtf8Bytes(new GoogleClient(request.ClientId, request.ClientSecret)),
            "utf8", EgoConstants.RodaShellCallerId, "personal");
        audit.Append(callerId, "account.set_client", ClientSecretId, "saved", "owner");
        return new AccountSetClientResult(true);
    }

    public AccountSignInStartResult StartSignIn(string callerId, MetaOnlyRequest request)
    {
        Admit(callerId, request.Meta, "account.sign_in");
        GoogleClient client = ReadClient();

        var pending = new PendingSignIn(client);
        Interlocked.Exchange(ref _pending, pending)?.Dispose();

        string challenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(pending.Verifier)));
        var query = new Dictionary<string, string>
        {
            ["client_id"] = client.ClientId,
            ["redirect_uri"] = pending.RedirectUri,
            ["response_type"] = "code",
            ["scope"] = "openid email " + string.Join(' ', CalendarScopes),
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["state"] = pending.State,
            // Without these two, Google leaves the refresh token out when the person has signed in before.
            ["access_type"] = "offline",
            ["prompt"] = "consent"
        };
        return new AccountSignInStartResult("https://accounts.google.com/o/oauth2/v2/auth?" +
            string.Join('&', query.Select(p => p.Key + "=" + Uri.EscapeDataString(p.Value))));
    }

    public async Task<AccountSignInResult> FinishSignInAsync(string callerId, MetaOnlyRequest request, CancellationToken ct = default)
    {
        Admit(callerId, request.Meta, "account.sign_in");
        PendingSignIn pending = _pending ?? throw new EgoException(EgoErrorCode.InvalidRequest, "No sign-in has been started.");

        string? code;
        try
        {
            code = await pending.Answer.WaitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.CompareExchange(ref _pending, null, pending);
            pending.Dispose();
        }
        if (code is null)
        {
            audit.Append(callerId, "account.sign_in", AccountPrefix + "*", "denied", "google");
            throw new EgoException(EgoErrorCode.Denied, "The sign-in was refused at Google.");
        }

        JsonElement tokens = await PostAsync(TokenEndpoint, pending.Client, new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["code_verifier"] = pending.Verifier,
            ["redirect_uri"] = pending.RedirectUri
        }, ct).ConfigureAwait(false);
        string refreshToken = tokens.GetProperty("refresh_token").GetString()!;

        string[] granted = tokens.GetProperty("scope").GetString()!.Split(' ');
        if (CalendarScopes.Except(granted).Any())
        {
            await RevokeAsync(refreshToken, ct).ConfigureAwait(false);
            audit.Append(callerId, "account.sign_in", AccountPrefix + "*", "denied", "calendar-left-out");
            throw new EgoException(EgoErrorCode.Denied, "The calendar permission was left out at Google.");
        }

        // The ID token comes straight from Google over TLS, so its signature needs no check of its own (OpenID Connect Core 3.1.3.7).
        string payload = tokens.GetProperty("id_token").GetString()!.Split('.')[1];
        JsonElement person = JsonElement.Parse(Base64Url.DecodeFromChars(payload));
        string accountId = AccountPrefix + person.GetProperty("sub").GetString();
        string email = person.GetProperty("email").GetString()!;

        SecretMetadata meta = vault.Set(accountId, email, Encoding.UTF8.GetBytes(refreshToken), "utf8", EgoConstants.RodaShellCallerId, "personal");
        KeepAccessToken(accountId, tokens);
        audit.Append(callerId, "account.sign_in", accountId, "signed_in", "google");
        await notifications.NotifySecretChangedAsync(accountId, EgoConstants.RodaShellCallerId, meta.Version == 1 ? "created" : "updated", meta.Version, ct).ConfigureAwait(false);
        return new AccountSignInResult(accountId, email);
    }

    public AccountSignInCancelResult CancelSignIn(string callerId, MetaOnlyRequest request)
    {
        Admit(callerId, request.Meta, "account.sign_in");
        PendingSignIn? pending = Interlocked.Exchange(ref _pending, null);
        pending?.Dispose();
        return new AccountSignInCancelResult(pending is not null);
    }

    public async Task<AccountTokenResult> GetTokenAsync(string callerId, AccountIdRequest request, CancellationToken ct = default)
    {
        Admit(callerId, request.Meta, "account.token");
        string refreshToken = ReadRefreshToken(request.AccountId);

        if (_accessTokens.TryGetValue(request.AccountId, out AccountTokenResult? held) && held.ExpiresUtc > DateTimeOffset.UtcNow.AddMinutes(2))
            return held;

        try
        {
            JsonElement tokens = await PostAsync(TokenEndpoint, ReadClient(), new()
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken
            }, ct).ConfigureAwait(false);
            audit.Append(callerId, "account.token", request.AccountId, "allowed", "google");
            return KeepAccessToken(request.AccountId, tokens);
        }
        catch (EgoException ex) when (ex.ErrorCode == EgoErrorCode.SignInNeeded)
        {
            audit.Append(callerId, "account.token", request.AccountId, "sign_in_needed", "google");
            throw;
        }
    }

    public async Task<AccountSignOutResult> SignOutAsync(string callerId, AccountIdRequest request, CancellationToken ct = default)
    {
        Admit(callerId, request.Meta, "account.sign_out");
        string refreshToken = ReadRefreshToken(request.AccountId);

        bool revoked = await RevokeAsync(refreshToken, ct).ConfigureAwait(false);
        vault.Delete(request.AccountId);
        _accessTokens.TryRemove(request.AccountId, out _);
        audit.Append(callerId, "account.sign_out", request.AccountId, revoked ? "revoked" : "removed_here_only", "google");
        await notifications.NotifySecretChangedAsync(request.AccountId, EgoConstants.RodaShellCallerId, "deleted", 0, ct).ConfigureAwait(false);
        return new AccountSignOutResult(revoked);
    }

    private void Admit(string callerId, RequestMeta? meta, string action)
    {
        replay.ValidateAndRecord(meta);
        if (!string.Equals(callerId, EgoConstants.RodaShellCallerId, StringComparison.Ordinal))
        {
            audit.Append(callerId, action, "*", "denied", "shell-only");
            throw new EgoException(EgoErrorCode.Denied, $"Action '{action}' is restricted to '{EgoConstants.RodaShellCallerId}'.");
        }
    }

    private GoogleClient ReadClient() =>
        JsonSerializer.Deserialize<GoogleClient>(vault.Get(ClientSecretId).Plaintext)!;

    private string ReadRefreshToken(string accountId)
    {
        // Any other secret would be sent to Google as if it were a token.
        if (!accountId.StartsWith(AccountPrefix, StringComparison.Ordinal))
            throw new EgoException(EgoErrorCode.InvalidRequest, "That is not a Google account.");
        return Encoding.UTF8.GetString(vault.Get(accountId).Plaintext);
    }

    private AccountTokenResult KeepAccessToken(string accountId, JsonElement tokens) =>
        _accessTokens[accountId] = new AccountTokenResult(
            tokens.GetProperty("access_token").GetString()!,
            DateTimeOffset.UtcNow.AddSeconds(tokens.GetProperty("expires_in").GetInt32()));

    private async Task<bool> RevokeAsync(string refreshToken, CancellationToken ct)
    {
        try
        {
            using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = refreshToken });
            using HttpResponseMessage response = await http.PostAsync(RevokeEndpoint, form, ct).ConfigureAwait(false);
            // 400: Google no longer knows the token, so there is nothing left to revoke.
            return response.IsSuccessStatusCode || response.StatusCode == System.Net.HttpStatusCode.BadRequest;
        }
        catch (Exception ex) when (IsNetworkFailure(ex, ct))
        {
            return false;
        }
    }

    private async Task<JsonElement> PostAsync(string url, GoogleClient client, Dictionary<string, string> fields, CancellationToken ct)
    {
        fields["client_id"] = client.ClientId;
        if (client.ClientSecret is not null)
            fields["client_secret"] = client.ClientSecret;

        try
        {
            using var form = new FormUrlEncodedContent(fields);
            using HttpResponseMessage response = await http.PostAsync(url, form, ct).ConfigureAwait(false);
            if ((int)response.StatusCode >= 500)
                throw new EgoException(EgoErrorCode.NetworkFailed, $"Google answered {(int)response.StatusCode}.");

            JsonElement body = JsonElement.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
            if (response.IsSuccessStatusCode)
                return body;

            string error = body.GetProperty("error").GetString()!;
            throw error == "invalid_grant"
                ? new EgoException(EgoErrorCode.SignInNeeded, "Google no longer accepts this sign-in.")
                : new EgoException(EgoErrorCode.InvalidRequest, $"Google refused the request: {error}.");
        }
        catch (Exception ex) when (IsNetworkFailure(ex, ct))
        {
            throw new EgoException(EgoErrorCode.NetworkFailed, "Google could not be reached.");
        }
    }

    // HttpClient reports its own timeout as a cancelled task. JsonException: a hotel or company login page answered instead.
    private static bool IsNetworkFailure(Exception ex, CancellationToken ct) =>
        ex is HttpRequestException or JsonException || ex is TaskCanceledException && !ct.IsCancellationRequested;

    internal sealed record GoogleClient(string ClientId, string? ClientSecret);
}
