# Spoke-Ego for developers

Back to the [README](../README.md).

Read these first:

- [THREAT-MODEL.md](THREAT-MODEL.md): what Ego protects, how, and what stays outside it
- [INTERFACE.md](INTERFACE.md): the pipe, the messages, the grant policies and the error codes

## Layout

- `src/Ego.Core` — Envelope encryption (AES-256-GCM + DPAPI), grant policy engine, replay guard, sealed audit log, and shared protocol models.
- `src/Ego.Daemon` — `ego-daemon.exe`: user-SID-locked local named-pipe JSON-RPC server (`StreamJsonRpc`), caller verification (PID → path + SHA-256 manifest), Windows Hello consent, live revocation notifications, and Google sign-in (OAuth 2.0 with PKCE).
- `src/Ego.Client` — Named-pipe client library for Roda and Spokes.
- `tests/Ego.Tests` — Cryptographic, tamper-detection, grant, replay, migration, and end-to-end pipe tests.

## Build and test

You need Windows and the .NET 10 SDK.

```powershell
dotnet test Spoke-Ego.slnx
```

The tests use the real DPAPI and real named pipes, so most of them run only on Windows. On Linux, the solution builds with
`-p:EnableWindowsTargeting=true`.

## Command line

```
ego-daemon.exe [--data-dir <folder>] [--pipe-name <name>] [--manifest <file>]
```

| Option | Default |
|---|---|
| `--data-dir` | `%LOCALAPPDATA%\Roda\Spoke-Ego` |
| `--pipe-name` | `Roda.Ego.<UserSID>` |
| `--manifest` | `callers.json` in the data folder |

There is no switch that turns off the check of the calling program. For local development, add the program that you built to
a manifest file of your own, with its path and SHA-256 hash.

The daemon runs until its process ends or it gets Ctrl+C. When it cannot start, the reason is in the Windows event log
(Application, source `.NET Runtime`). [The vault files](VAULT-FILES.md) describes its files.

## Releases

1. Set the version in `Directory.Build.props`.
2. Write the release notes in `docs/release-notes/<version>.md`.
3. Open a pull request. GitHub tests, packs and starts the program on Windows.
4. Merge it. GitHub does the same again and then publishes the release. If a test fails, it publishes nothing.

`pack.ps1` runs the tests and makes the files in `release\`. It stops if there are changes that are not committed.

Each zip holds `ego-daemon.exe` for 64-bit Windows, the licence files and `README.md`. The one whose name ends in `-net10` is
small and runs on the .NET that Roda's Spokes share; the other has .NET in it. Roda's Spoke Manager downloads the small one, or
the other if it cannot get .NET, and checks it against `SHA256SUMS`.
