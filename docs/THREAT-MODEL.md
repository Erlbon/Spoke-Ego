# Spoke-Ego Threat Model (v1)

Status: Draft (19 Dec 2026)  
Decisions: Roda ROADMAP §3z, cards `3850A–3858A`  
Licence: Apache License 2.0 (`3857A`)

---

## 1. Purpose and v1 Scope

Spoke-Ego is a standalone Windows local daemon (`ego-daemon.exe`; since 0.2.0 it connects to Google's sign-in servers, and only once the person signs in there) that holds secrets for Roda and its Spokes, enforces per-caller grants (including optional Windows Hello consent), and writes a tamper-evident audit log.

**In scope for v1 (`3850A`):**
- Local encrypted secrets vault (no size cap; replaces Windows Credential Manager's 2,560-byte limit).
- Named-pipe JSON-RPC server locked to the current Windows user.
- Per-caller verification (PID → executable path + SHA-256 hash against Roda's installed parts manifest; `3852A`).
- Per-secret / per-namespace grant engine with Windows Hello (`UserConsentVerifier`) and live revocation notifications (`3858A`).
- Hash-chained audit log.
- Automatic one-time migration from Roda's interim Windows Credential Manager entries (`3855A`).

**Explicitly out of scope for v1 (deferred to later slices):**
- OAuth 2.0 / OIDC browser sign-in and short-lived token refresh (`3850A`). Built for Google in 0.2.0: threats T11 and T12.
- Direct TPM sealing of the master key (`3851A` — deferred until encrypted backup/recovery exists).
- Non-account action approvals for AI agents, MCP tools, or admin elevation (`3853A`).
- Encrypted backup/export files (`3856A`).
- Windows OpenSSH agent pipe server (`\\.\pipe\openssh-ssh-agent`).
- Release `WinVerifyTrust` code-signature enforcement (`3852A` — upgrades the v1 hash check once release signing lands).

---

## 2. Assets and Non-Assets

### Protected assets
1. **Stored secrets:** Chat account passwords and history encryption keys (Spoke-Garrio), database connection credentials (Spoke-Quaero), remote machine/Tailscale/VNC logins (Machines/Quadrum), and optional Code/AI room API keys (`3854A`).
2. **Vault master key & per-secret data encryption keys (DEKs).**
3. **Grant policy table:** Which Spoke binary may access which secret or namespace, and under what consent rule.
4. **Audit log integrity:** Complete, ordered record of secret reads, writes, denials, migrations, and revocations.

### Explicit non-assets (never held or claimed by Ego)
- **Windows user passwords** (running as another user stays Windows' own prompt).
- **Website passwords** (Ego is not a browser password manager).
- **Third-party unencrypted plugin files** that Ego does not own (for example, Garrio's WhatsApp plugin session database `whatsmeow.db`). Ego's UI must state clearly what Ego protects and what stays outside it.
- **RodaPE:** Ego does not run on a rescue stick.

---

## 3. Trust Boundaries and Honest Windows Reality

### Trust boundaries
1. **Offline disk / physical theft boundary:** Vault files on disk vs. a stolen drive or backup read on another PC.
2. **Cross-user Windows boundary:** Current Windows user vs. other local accounts on the same PC.
3. **Inter-process boundary (Roda / Spokes ↔ Ego):** Roda's WPF shell and individual Spokes run in separate processes from `ego-daemon.exe`, communicating only over a local named pipe. Crashes, memory dumps, or bugs in Roda or a Spoke cannot read Ego's vault memory.
4. **Physical presence boundary:** Someone walking up to an unlocked PC while the user is away (guarded for sensitive secrets by Windows Hello).

### What Ego does NOT claim to stop
**Malicious code already running as the same Windows user.** On Windows, any process under the user's own account and integrity level can call DPAPI (`CryptUnprotectData`). It can also inject into another same-user process, or read user-owned files. It can also run its own code inside a trusted program (for example with `DOTNET_STARTUP_HOOKS`, or by replacing a DLL next to the `.exe`) and edit `callers.json`. Spoke-Ego does **not** pretend to be a sandbox against same-user malware; it **scopes** Roda's own parts to least privilege, **slows** opportunistic access, and **logs** every use.

**Rollback to an older copy.** Someone who can write the user's files can put back an older `vault.json`, `grants.json`, or audit log together with its head file. Each is validly sealed, so Ego accepts it: restoring a backup must work, and v1 has no TPM counter to tell the two apart.

**Loss of the Windows profile.** The master key is bound to the Windows account through DPAPI. A copied `vault.json` generally cannot be opened on another PC or after Windows is reinstalled, so a file backup alone is not a usable backup until encrypted export exists (`3856A`).

---

## 4. Cryptographic Design (`3851A`)

**Rule:** No custom cryptography. Every primitive comes from `.NET` (`System.Security.Cryptography` / Windows CNG).

| Layer | Mechanism | Notes |
|---|---|---|
| Per-secret encryption | **AES-256-GCM** with a unique random 256-bit DEK and random 96-bit nonce per write | Authenticated Additional Data (AAD) binds envelope version, requested `secret_id`, namespace and key version, so neither ciphertext nor a whole entry can be moved to another secret |
| Master key wrapping | Random 256-bit master key wraps each DEK (AES-256-GCM) | Master key itself is protected at rest using Windows DPAPI (`ProtectedData.Protect`, `DataProtectionScope.CurrentUser`) with an Ego-specific entropy constant that names the vault format |
| Vault and grants seal | HMAC-SHA256 with keys derived from the master key (HKDF) | Covers owners, labels and policies, which are readable but not editable. An edited vault is refused; edited, damaged or missing grants are dropped, so every read asks or is denied |
| Metadata separation | Secret labels, namespaces, timestamps, and grant rules stored outside secret ciphertext | Listing secrets in UI never decrypts secret payloads |
| Memory hygiene | Plaintext secret `byte[]` buffers zeroed immediately after use via `CryptographicOperations.ZeroMemory` | Avoid long-lived `string` copies inside `Ego.Core` / `Ego.Daemon` |
| File persistence | Atomic write (`*.tmp` + flush + `File.Move(..., overwrite: true)`) with user-only NTFS ACL; memory changes only after the write succeeded | Prevents truncated/corrupted vaults on power loss. `daemon.lock` keeps a second daemon off the same files |
| Sensitive consent | Windows Hello via `Windows.Security.Credentials.UI.UserConsentVerifier` | Clean MSJW fallback message if Windows Hello is not configured on the PC |
| Audit log integrity | HMAC-SHA256 chain over JSONL entries (`prev_hash`, `entry_hash`) and a sealed head file (`audit.head.json`) with the last entry | Detects deleted, inserted, or edited lines, a cut-off end and a deleted log; never records secret values. Entries from before vault format 2 have plain SHA-256 hashes |

---

## 5. Channel and Caller Authentication (`3852A`)

- **Transport:** Local named pipe `\\.\pipe\Roda.Ego.<UserSID>`, created with `PIPE_REJECT_REMOTE_CLIENTS` and a DACL granting access **only** to the current user SID (no `Everyone`, no network ports). The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so the daemon stops if another program already has the name.
- **Caller verification (every connection):**
  1. Obtain client PID via `GetNamedPipeClientProcessId`.
  2. Open process with `PROCESS_QUERY_LIMITED_INFORMATION` and read full NT/Win32 image path (`QueryFullProcessImageName`).
  3. Compute SHA-256 of the executable on disk and match `(path, sha256)` against Roda's installed parts manifest (or Ego's own trusted-callers list). Both must match. An entry without a path gives no standing permission: every read asks the user, and `roda-shell` is refused.
  4. The hash covers the `.exe` only. It tells Roda's parts apart and catches outdated ones; it does not stop a program running as the same user (section 3).
  5. The caller must stay on the list: every request on an open connection checks it again. An unreadable list trusts nobody. Rejected connections are logged.
  6. **No "disable checks" dev switch:** Local development registers the built binary's hash explicitly in a local manifest rather than turning verification off.
  7. **Release upgrade path:** Once Roda and Spokes are code-signed (SignPath Foundation or Azure Trusted Signing), add `WinVerifyTrust` publisher verification on top of the manifest check.
- **Replay protection (every request):** Each RPC request carries a unique random `nonce` (128-bit hex) and UTC timestamp `ts`. The daemon rejects requests outside a ±30-second window or with a previously seen nonce within the window.

---

## 6. Threat Matrix and Mitigations

| # | Threat | Impact | Mitigation in v1 | Residual Risk |
|---|---|---|---|---|
| T1 | **Stolen PC / copied disk read offline** | Exposure of all stored secrets | Master key DPAPI-protected under user's Windows login; per-secret AES-256-GCM | Low (assuming Windows account password/BitLocker) |
| T2 | **Another Windows user on the same PC** | Unauthorized secret read | User-only NTFS ACL on vault + DPAPI `CurrentUser` + user-SID pipe DACL | Low |
| T3 | **Confused deputy / over-privileged Spoke** (e.g., Spoke-Quaero tries to read Garrio's history key) | Cross-Spoke secret leak | Strict namespace/secret grants checked on every `secret.get` against verified caller identity | Low for benign/buggy Spokes |
| T4 | **Roda UI crash dump / log leakage** | Secrets appear in crash dumps, `settings.json`, or logs | Secrets live in `ego-daemon.exe`, never in Roda's settings or logs; exception messages never include secret text | Low (client still holds active secret in memory while in use; mitigated by `grant.revoked` wipe) |
| T5 | **Ciphertext swap / vault tampering on disk** | Attacker swaps secret A's ciphertext into secret B | AES-256-GCM AAD binds `secret_id` and `namespace`; tampered ciphertext fails tag verification | Low |
| T6 | **Captured pipe message replayed** | Unauthorized repeat secret fetch | Per-request 128-bit nonce + ±30s timestamp window checked by daemon | Low |
| T7 | **Unattended unlocked PC** | Bystander triggers a sensitive secret read | Per-grant `WindowsHello` policy forces biometric/PIN verification via `UserConsentVerifier`; loosening such a rule needs Windows Hello too | Medium for `Silent` / `AlwaysAllow` grants (by design) |
| T8 | **Audit log tampering** | Hiding unauthorized secret access | Keyed hash chain and sealed head; `audit.verify` surfaces any broken link, truncation or deletion, and a break stays visible | Same-user malware can derive the key through DPAPI, or restore an older log and head together |
| T9 | **Partial failure during Credential Manager migration (`3855A`)** | Lost secret (e.g., Garrio history key) | Write to Ego → read back from the vault file & verify byte equality → only then delete old Credential Manager entry; log outcome | Very low |
| T10 | **Malicious same-user binary impersonates or injects into a Spoke** | Secret extraction | Out of Windows' same-user security boundary; slowed by hash check + Windows Hello + audit trail | Inherent OS limitation (documented honestly) |
| T11 | **Another program answers or intercepts the browser's return from Google** | Sign-in to the wrong account, or a stolen code | The listener is on `127.0.0.1` with exclusive use of its port, open only during a sign-in; an answer without the random `state` is ignored; a caught code is useless without the PKCE verifier, which never leaves Ego | Low |
| T12 | **The Google refresh token leaks** | Lasting read access to the calendar | Never handed out, not even to Roda (`account/*` is refused by all `secret.*` methods); only read-only calendar permissions; sign-out revokes it at Google | Access tokens in Roda's memory work for about an hour |

---

## 7. Security Verification Before Release

1. **Automated security test suite (`Ego.Tests`):**
   - Envelope crypto round-trips, wrong-AAD rejection, flipped-bit ciphertext/tag failure.
   - Replay rejection (duplicate nonce, expired timestamp).
   - Cross-caller grant denial (caller A cannot read caller B's secret).
   - Audit chain verification (detects edited, deleted, or reordered entries, a cut-off end and a deleted log).
   - Migration idempotency and failure-safety (old Credential Manager entry is never deleted if Ego write fails).
2. **Fuzz testing (not done yet):** `SharpFuzz` targets on the JSON-RPC message deserializer and vault file parser.
3. **Outside review:** Keep `Ego.Core` + `Ego.Daemon` minimal and dependency-light so an independent security review is practical before v1 release.
