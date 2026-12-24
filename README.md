# Spoke-Ego

Local identity and secrets vault for Roda and its Spokes.

- **Threat model:** `docs/THREAT-MODEL.md`
- **Pipe protocol:** `docs/INTERFACE.md`
- **Licence:** Apache License 2.0

## Layout

- `src/Ego.Core` — Envelope encryption (AES-256-GCM + DPAPI), grant policy engine, replay guard, sealed audit log, and shared protocol models.
- `src/Ego.Daemon` — `ego-daemon.exe`: user-SID-locked local named-pipe JSON-RPC server (`StreamJsonRpc`), caller verification (PID → path + SHA-256 manifest), Windows Hello consent, live revocation notifications, and Google sign-in (OAuth 2.0 with PKCE).
- `src/Ego.Client` — Named-pipe client library for Roda and Spokes.
- `tests/Ego.Tests` — Cryptographic, tamper-detection, grant, replay, migration, and end-to-end pipe tests.

## Files

In `%LOCALAPPDATA%\Roda\Spoke-Ego`:

- `vault.json`, `grants.json` — sealed; do not edit them by hand. A daemon that refuses to start says why in the Windows event log (Application, source ".NET Runtime").
- `callers.json` — the programs Ego trusts, written by Roda.
- `audit.jsonl`, `audit.head.json` — the activity log and its sealed end. They belong together.
- `vault.v1.json`, `grants.v1.json` — your files as v0.1.0 left them, kept at the upgrade to vault format 2. v0.1.0 cannot open the new format; to go back to it, put these two copies back under their old names. They lack everything saved after the upgrade, and v0.1.0 will report the activity log as changed.
- `*.damaged-<time>.*` — a damaged log or grants file, set aside so the daemon could start.

## Build & Test

```powershell
dotnet test Spoke-Ego.slnx
```
