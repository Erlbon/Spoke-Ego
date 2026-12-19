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

var vault = new VaultStore(Path.Combine(dataDir, "vault.json"));
var grants = new GrantStore(Path.Combine(dataDir, "grants.json"));
var replay = new ReplayGuard();
var audit = new AuditLog(Path.Combine(dataDir, "audit.jsonl"));
var consent = new WindowsHelloConsentVerifier();
var prompter = new DenyByDefaultPrompter();
var verifier = WindowsCallerVerifier.FromManifestFile(manifestPath);

EgoService? service = null;
await using var server = new EgoPipeServer(pipeName, verifier, () => service!);
service = new EgoService(vault, grants, replay, audit, consent, prompter, server);

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    shutdown.Cancel();
};

server.Start();
Console.WriteLine($"ego-daemon listening on \\\\.\\pipe\\{pipeName}");

try
{
    await Task.Delay(Timeout.Infinite, shutdown.Token);
}
catch (OperationCanceledException) { }
