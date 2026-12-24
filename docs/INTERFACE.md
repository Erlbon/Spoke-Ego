# Spoke-Ego Interface Contract (v1)

Status: Draft (19 Dec 2026)  
Decisions: Roda ROADMAP §3z, cards `3850A–3858A`; Garrio requirements in `roda/docs/garrio-engine-contract.md`  
Licence: Apache License 2.0 (`3857A`)

---

## 1. Transport and Lifecycle

- **Executable:** `ego-daemon.exe` (self-contained or framework-dependent `.NET` process, distributed via Roda's Spoke Manager with `SHA256SUMS`).
- **Pipe name:** `\\.\pipe\Roda.Ego.<UserSID>` (local machine only; `PIPE_REJECT_REMOTE_CLIENTS`; DACL permits only `<UserSID>`).
- **Wire protocol:** JSON-RPC 2.0 over the named pipe using `StreamJsonRpc` (`HeaderDelimitedMessageHandler`, UTF-8 JSON).
- **Lifecycle:** Started on demand by Roda (or at sign-in when enabled); survives Roda UI restarts; shuts down cleanly on logoff or explicit stop.
- **Graceful absence:** Every caller must handle pipe-not-found / connection-refused cleanly. Roda and its Spokes run without Ego; features that require Ego disable or report that Ego is unavailable.

---

## 2. Caller Identity and Request Envelope

### Connection authentication (`3852A`)
When a client connects, `ego-daemon.exe` resolves the client's identity from the OS pipe handle (`GetNamedPipeClientProcessId` → `QueryFullProcessImageName` → SHA-256 hash) and maps it to a known `caller_id` (e.g. `roda-shell`, `spoke-garrio`, `spoke-quaero`, `spoke-quadrum`). Unknown or modified binaries are rejected before any RPC executes: the daemon closes the pipe. A caller taken off the list while connected gets `EGO_CALLER_UNTRUSTED` on its next request.

An entry in `callers.json` needs `caller_id`, `path` and `sha256`. An entry without a path still loads, but its hash alone gives no standing permission: the user is asked on every `secret.get`, and the answer is not saved. An entry for `roda-shell` without a path is ignored. Roda writes the full list again each time it starts.

### Replay protection
Every request `params` object must include a `meta` block:

```json
{
  "meta": {
    "nonce": "9f86d081884c7d659a2feaa0c55ad015",
    "ts": "2026-12-19T22:45:00Z"
  }
}
```

- `nonce`: 32-character lowercase hex (128 bits of CSPRNG randomness), unique per request.
- `ts`: ISO-8601 UTC timestamp within ±30 seconds of daemon clock.
- Reused nonces or stale timestamps fail with `EGO_REPLAY_DETECTED`.

---

## 3. Data Model

### Secret IDs and namespaces
Secret IDs use lowercase hierarchical paths: `<namespace>/<key>`, restricted to `[a-z0-9._/-]`, max 128 chars, no `..` segments.

Reserved v1 namespaces:
- `garrio/history-key` — Garrio encrypted archive passphrase
- `garrio/history-plain-confirmed` — explicit user confirmation for unencrypted history (`"1"`)
- `garrio/account/<protocol>/<name>` — chat account passwords
- `quaero/connection/<id>` — database connection secrets
- `machines/<id>` — remote machine / VNC / Tailscale logins
- `code/provider/<name>` — optional Code/AI room API keys (`3854A`)
- `account/google-client`, `account/google/<number>` — Roda's registration with Google and the sign-ins (label: the email address). `secret.get`, `secret.set`, `secret.delete` and `secret.migrate_batch` refuse this namespace for every caller; only the methods in section 4.5 use it

### Secret metadata (readable without decrypting secret values)
```json
{
  "secret_id": "garrio/history-key",
  "namespace": "garrio",
  "label": "Chat history key",
  "owner_caller": "spoke-garrio",
  "profile": "personal",
  "created_utc": "2026-12-19T22:00:00Z",
  "updated_utc": "2026-12-19T22:00:00Z",
  "version": 1
}
```

### Grant policies (`3858A`)
Each grant maps `(caller_id, scope)` where `scope` is either a single `secret_id` or a namespace prefix (`garrio/*`):

| Policy | Behaviour on `secret.get` |
|---|---|
| `Silent` | Allowed without prompting (used for auto-granted migrated secrets of the owning Spoke, `3858A`) |
| `AskOnce` | Prompts the user on first use; user may pick *Allow once*, *Always allow* (upgrades to `Silent`), *Require Windows Hello*, or *Deny* |
| `AskEveryTime` | Prompts the user on every `secret.get` |
| `WindowsHello` | Triggers `UserConsentVerifier` on every `secret.get` |
| `Deny` | Always rejected with `EGO_DENIED` |

---

## 4. RPC Methods (Client → Daemon)

All methods require valid `meta` (`nonce`, `ts`). Secrets are transmitted as UTF-8 strings or base64-encoded binary (`encoding: "utf8" | "base64"`) and are **never** written to logs or error messages.

### 4.1 Health & Discovery

#### `ego.ping`
Allowed for any verified caller.
- **Params:** `{ "meta": { ... } }`
- **Result:**
  ```json
  {
    "protocol_version": 1,
    "daemon_version": "0.2.0",
    "caller_id": "spoke-garrio",
    "windows_hello_available": true,
    "capabilities": ["vault", "grants", "audit", "migrate"]
  }
  ```

### 4.2 Secrets

#### `secret.set`
Creates or updates a secret. Caller must own the target namespace (`spoke-<namespace>`; `spoke-quadrum` also owns `machines`), or already own the secret (or be `roda-shell` acting on behalf of the user in Settings).
- **Params:**
  ```json
  {
    "meta": { ... },
    "secret_id": "garrio/history-key",
    "label": "Chat history key",
    "value": "<secret>",
    "encoding": "utf8",
    "profile": "personal",
    "expected_version": null
  }
  ```
  `expected_version` (optional integer) enables optimistic concurrency checks.
- **Result:** `{ "secret_id": "garrio/history-key", "version": 1, "updated_utc": "..." }`

#### `secret.get`
Returns a secret value if the caller has an active grant (prompting or running Windows Hello per policy). Logs every allow/deny to the audit chain; a question without an answer has the outcome `timed_out`.
- **Params:**
  ```json
  {
    "meta": { ... },
    "secret_id": "garrio/history-key",
    "reason": "Open chat history archive"
  }
  ```
- **Result:**
  ```json
  {
    "secret_id": "garrio/history-key",
    "value": "<secret>",
    "encoding": "utf8",
    "version": 1
  }
  ```

#### `secret.delete`
Deletes a secret and revokes any grants bound exclusively to it. Emits `grant.revoked` to the connected clients that have access to that secret: its owner, `roda-shell`, and callers with a grant other than `Deny`.
- **Params:** `{ "meta": { ... }, "secret_id": "garrio/history-key" }`
- **Result:** `{ "deleted": true }`

#### `secret.exists`
Checks whether a secret exists without decrypting it or triggering a Windows Hello prompt. (Used e.g. to check `garrio/history-plain-confirmed` or display "History key set" state.)
- **Params:** `{ "meta": { ... }, "secret_id": "garrio/history-plain-confirmed" }`
- **Result:** `{ "exists": true, "version": 1 }`

#### `secret.list_meta`
Lists secret metadata (never values). Callers see only secrets in namespaces they own or have grants for; `roda-shell` sees all metadata for the Ego UI page.
- **Params:** `{ "meta": { ... }, "namespace": "garrio" }` (`namespace` optional for `roda-shell`)
- **Result:** `{ "items": [ { ...SecretMetadata... } ] }`

#### `secret.migrate_batch` (`3855A`, `3858A`)
Restricted to `roda-shell`. Imports interim Windows Credential Manager secrets into Ego one by one. Verifies each written secret by decrypting it from the vault file before returning success. Creates a `Silent` grant for the specified `owner_caller`, so existing users are not asked again.
- **Params:**
  ```json
  {
    "meta": { ... },
    "items": [
      {
        "secret_id": "garrio/history-key",
        "label": "Chat history key",
        "value": "<secret>",
        "encoding": "utf8",
        "owner_caller": "spoke-garrio",
        "source": "windows-credential-manager"
      }
    ]
  }
  ```
- **Result:** `{ "migrated": ["garrio/history-key"], "skipped_existing": [] }`  
  *Rule:* `roda-shell` deletes each legacy Credential Manager entry **only** if its `secret_id` appears in `migrated`. An item Ego already holds with the same value counts as `migrated`, so an interrupted batch can be repeated; with another value it is in `skipped_existing`.

### 4.3 Grants (Restricted to `roda-shell` / Ego UI)

#### `grant.list`
- **Params:** `{ "meta": { ... }, "caller_id": null }`
- **Result:** `{ "grants": [ { "grant_id": "...", "caller_id": "spoke-garrio", "scope": "garrio/*", "policy": "Silent", "updated_utc": "..." } ] }`

#### `grant.set`
- **Params:** `{ "meta": { ... }, "caller_id": "spoke-garrio", "scope": "garrio/history-key", "policy": "WindowsHello" }`
- **Result:** `{ "grant_id": "...", "policy": "WindowsHello" }`
- `WindowsHello` can only be set on a PC where Windows Hello is available. A looser policy for a scope where any caller needs Windows Hello asks for Windows Hello first (`EGO_HELLO_FAILED` otherwise).

#### `grant.revoke`
Takes back standing permission: afterwards the owner is asked again and other callers are denied. Revoking never loosens access: `AskEveryTime`, `WindowsHello` and `Deny` rules stay if removing them would. Immediately pushes `grant.revoked` to any connected client matching `caller_id`.
- **Params:** `{ "meta": { ... }, "caller_id": "spoke-garrio", "scope": "garrio/history-key" }`
- **Result:** `{ "revoked": true, "notified_connections": 1 }`

### 4.4 Audit Log (Restricted to `roda-shell` / Ego UI)

#### `audit.tail`
- **Params:** `{ "meta": { ... }, "limit": 50, "before_seq": null }`
- **Result:** `{ "entries": [ { "seq": 42, "ts": "...", "caller_id": "spoke-garrio", "action": "secret.get", "secret_id": "garrio/history-key", "outcome": "allowed", "policy": "Silent", "prev_hash": "...", "entry_hash": "..." } ] }`

#### `audit.verify`
Verifies the full hash chain from entry 1 to the sealed head, so a cut-off end or a deleted log is reported as well.
- **Params:** `{ "meta": { ... } }`
- **Result:** `{ "valid": true, "entries_checked": 42, "first_broken_seq": null }`

### 4.5 Google accounts (Restricted to `roda-shell`; `ego.ping` lists `accounts`)

OAuth 2.0 with PKCE in the person's own browser. The refresh token stays in Ego; Roda gets access tokens that last about an hour. Permissions asked for: the address, and reading the calendar list and events.

| Method | Params besides `meta` | Result |
|---|---|---|
| `account.set_client` | `client_id`, `client_secret` (may be null) | `{ "saved": true }` |
| `account.sign_in_start` | none | `{ "url": "https://accounts.google.com/..." }`; the caller opens it. Ego listens on `127.0.0.1` for the answer, five minutes at most. A new start ends the one before |
| `account.sign_in_finish` | none | `{ "account_id": "account/google/<number>", "email": "..." }`; waits for the browser |
| `account.sign_in_cancel` | none | `{ "cancelled": true }` |
| `account.token` | `account_id` | `{ "access_token": "...", "expires_utc": "..." }` |
| `account.sign_out` | `account_id` | `{ "revoked_at_google": true }`; `false` when Google could not be reached: removed here, still listed at Google |

A sign-in without the calendar permission is refused with `EGO_DENIED` and revoked at Google.

---

## 5. Notifications (Daemon → Connected Clients)

JSON-RPC notifications (no `id` field) pushed over active pipe connections:

### `grant.revoked`
Sent immediately when a user revokes a grant or deletes a secret affecting the connected caller.
```json
{
  "jsonrpc": "2.0",
  "method": "grant.revoked",
  "params": {
    "scope": "garrio/history-key",
    "reason": "user_revoked",
    "ts": "2026-12-19T22:50:00Z"
  }
}
```
**Client obligation:** Drop any in-memory copy of matching secret(s) immediately (e.g., Garrio clears cached account password / prompts user).

### `secret.changed`
Sent to subscribed/owning callers when a secret is created, updated, or deleted via Roda's Settings UI.
```json
{
  "jsonrpc": "2.0",
  "method": "secret.changed",
  "params": {
    "secret_id": "garrio/history-key",
    "change": "updated",
    "version": 2,
    "ts": "2026-12-19T22:51:00Z"
  }
}
```

### `approval.prompt` (Daemon → `roda-shell` RPC Request)
Sent with an `id` to the connected `roda-shell` client when a caller requests a secret whose grant policy is `AskOnce` or `AskEveryTime` (`3858A`, `3862A`). With several `roda-shell` connections the oldest is asked first; one that answers `-32601` (method not found) is skipped. A block set while the question is open wins over the answer. Fails closed (`Deny`) if no `roda-shell` connection can ask, and returns `EGO_PROMPT_TIMEOUT` if the user does not answer within 60 seconds.
- **Params:** `{ "caller_id": "spoke-garrio", "secret_id": "garrio/history-key", "label": "Chat history key", "reason": "Open chat history archive" }`
- **Result:** `{ "decision": "AllowOnce" | "AlwaysAllow" | "RequireWindowsHello" | "Deny" }`

---

## 6. Error Codes

Standard JSON-RPC error object `{ "code": -320xx, "message": "...", "data": { "reason": "..." } }`:

| Code | Symbolic Name | Meaning |
|---|---|---|
| `-32001` | `EGO_CALLER_UNTRUSTED` | Caller executable path and SHA-256 hash are not in the trusted manifest |
| `-32002` | `EGO_REPLAY_DETECTED` | Nonce reused or timestamp outside ±30s window |
| `-32003` | `EGO_DENIED` | Grant policy is `Deny` or user clicked Deny on the approval prompt |
| `-32004` | `EGO_HELLO_FAILED` | Windows Hello verification cancelled, failed, or unavailable |
| `-32005` | `EGO_NOT_FOUND` | Requested `secret_id` does not exist |
| `-32006` | `EGO_VERSION_CONFLICT` | `expected_version` did not match current secret version |
| `-32007` | `EGO_PROMPT_TIMEOUT` | Approval prompt timed out with no user response |
| `-32008` | `EGO_NAMESPACE_FORBIDDEN` | Caller attempted to write/list outside its permitted namespace |
| `-32009` | `EGO_SIGN_IN_NEEDED` | Google no longer accepts the sign-in; the person must sign in again |
| `-32010` | `EGO_NETWORK_FAILED` | Google could not be reached |

---

## 7. Verification Against Garrio Requirements

Checking all 5 requirements in `roda/docs/garrio-engine-contract.md`:
1. **Per-grant secret delivery on engine `ready`/reconnect:** `secret.get` returns `garrio/history-key` or `garrio/account/<protocol>/<name>` only to `spoke-garrio` / `roda-shell` under grant.
2. **Explicit unencrypted-history confirmation:** Stored distinctly as `garrio/history-plain-confirmed` (checked via `secret.exists`); never inferred from a missing key.
3. **Revocation notification:** `grant.revoked` pushes immediately over the open pipe so Garrio wipes in-memory secrets.
4. **No secret leakage:** Secrets stay in `ego-daemon.exe` encrypted vault; never in `settings.json`, logs, or Roda's control channel.
5. **Graceful degradation when Ego is absent:** If the pipe is unavailable, Garrio starts with no key, keeps history closed, and the SoMe room reports the state plainly.
