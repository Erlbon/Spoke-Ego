using Spoke.Ego.Core;
using Spoke.Ego.Daemon;

string dataDir = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "Roda", "Spoke-Ego");
string pipeName = EgoPipeServer.GetDefaultPipeName();
string? manifestPath = null;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--data-dir" && i + 1 < args.Length) dataDir = args[++i];
    else if (args[i] == "--pipe-name" && i + 1 < args.Length) pipeName = args[++i];
    else if (args[i] == "--manifest" && i + 1 < args.Length) manifestPath = args[++i];
}

manifestPath ??= Path.Combine(dataDir, "callers.json");
Directory.CreateDirectory(dataDir);

// Two daemons on one vault would overwrite each other's secrets. Held until the process ends.
using FileStream dataLock = File.Open(Path.Combine(dataDir, "daemon.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

// The pipe is claimed before any file is read or upgraded, so a daemon from before the lock keeps its files to itself.
var ready = new TaskCompletionSource<(EgoService Service, GoogleAccounts Accounts)>();
await using var server = new EgoPipeServer(pipeName, WindowsCallerVerifier.FromManifestFile(manifestPath),
    () => ready.Task.GetAwaiter().GetResult().Service,
    () => ready.Task.GetAwaiter().GetResult().Accounts);
server.Start();

var vault = new VaultStore(Path.Combine(dataDir, "vault.json"));
var grants = new GrantStore(Path.Combine(dataDir, "grants.json"), vault.DeriveKey("grants"), adoptUnsealed: !vault.IsSealed);
var audit = new AuditLog(Path.Combine(dataDir, "audit.jsonl"), vault.DeriveKey("audit"), adoptUnsealed: !vault.IsSealed);
vault.Seal();
if (grants.WasReset)
    audit.Append("ego-daemon", "grant.reset", "*", "damaged_or_missing", "none");
var replay = new ReplayGuard();
using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
ready.SetResult((
    new EgoService(vault, grants, replay, audit, new WindowsHelloConsentVerifier(), server, server),
    new GoogleAccounts(vault, replay, audit, server, http)));

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    shutdown.Cancel();
};

Console.WriteLine($"ego-daemon listening on \\\\.\\pipe\\{pipeName}");

try
{
    await Task.Delay(Timeout.Infinite, shutdown.Token);
}
catch (OperationCanceledException) { }
