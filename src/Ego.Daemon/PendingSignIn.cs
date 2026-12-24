using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using Spoke.Ego.Core;

namespace Spoke.Ego.Daemon;

/// <summary>
/// One sign-in under way: listens on 127.0.0.1 for the browser to come back from Google, for five minutes at most.
/// </summary>
internal sealed class PendingSignIn : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
    private readonly CancellationTokenSource _limit = new(TimeSpan.FromMinutes(5));
    private readonly TaskCompletionSource<string?> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public GoogleAccounts.GoogleClient Client { get; }
    public string Verifier { get; } = RandomText();
    public string State { get; } = RandomText();
    public string RedirectUri { get; }

    /// <summary>The code from Google, or null when the person said no.</summary>
    public Task<string?> Answer => _answer.Task;

    public PendingSignIn(GoogleAccounts.GoogleClient client)
    {
        Client = client;
        _listener.Start();
        RedirectUri = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";
        _limit.Token.Register(() =>
        {
            _listener.Stop();
            _answer.TrySetException(new EgoException(EgoErrorCode.PromptTimeout, "The sign-in was not finished within five minutes."));
        });
        _ = AcceptAsync(_limit.Token);
    }

    public void Dispose()
    {
        _answer.TrySetException(new EgoException(EgoErrorCode.Denied, "The sign-in was cancelled."));
        _limit.Cancel();
    }

    private async Task AcceptAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                // Side by side: browsers open spare connections that never send anything.
                TcpClient client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = ReplyAsync(client, ct);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
    }

    private async Task ReplyAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[16384];
                int length = 0;
                while (buffer.AsSpan(0, length).IndexOf("\r\n\r\n"u8) < 0)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(length), ct).ConfigureAwait(false);
                    if (read == 0)
                        return;
                    length += read;
                }

                string target = Encoding.ASCII.GetString(buffer, 0, length).Split(' ')[1];
                int question = target.IndexOf('?');
                var query = HttpUtility.ParseQueryString(question < 0 ? "" : target[question..]);
                bool isOurs = string.Equals(query["state"], State, StringComparison.Ordinal);
                string? code = query["code"];

                string text = !isOurs ? "Not found."
                    : code is not null ? "Google has answered. You can close this tab and go back to Roda."
                    : "Nothing was signed in. You can close this tab.";
                byte[] page = Encoding.UTF8.GetBytes($"<!doctype html><meta charset=\"utf-8\"><title>Roda</title><p style=\"font:16px system-ui;margin:3em\">{text}</p>");
                byte[] head = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {(isOurs ? "200 OK" : "404 Not Found")}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {page.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(head, ct).ConfigureAwait(false);
                await stream.WriteAsync(page, ct).ConfigureAwait(false);

                if (isOurs)
                    _answer.TrySetResult(code);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or IndexOutOfRangeException) { }
        }
    }

    private static string RandomText() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
}
