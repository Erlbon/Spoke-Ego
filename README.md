# Spoke-Ego

Local identity and secrets vault for Roda and its Spokes.

- **Threat model:** `docs/THREAT-MODEL.md`
- **Pipe protocol:** `docs/INTERFACE.md`
- **Licence:** Apache License 2.0

## Layout

- `src/Ego.Core` — Envelope encryption (AES-256-GCM + DPAPI), grant policy engine, replay guard, hash-chained audit log, and shared protocol models.
- `src/Ego.Daemon` — `ego-daemon.exe`: user-SID-locked local named-pipe JSON-RPC server (`StreamJsonRpc`), caller verification (PID → path + SHA-256 manifest), Windows Hello consent, and live revocation notifications.
- `src/Ego.Client` — Named-pipe client library for Roda and Spokes.
- `tests/Ego.Tests` — Cryptographic, tamper-detection, grant, replay, migration, and end-to-end pipe tests.

## Build & Test

```powershell
dotnet test Spoke-Ego.slnx
```
