# Spoke-Ego

Spoke-Ego is the vault for logins and secrets in [Roda](https://github.com/Erlbon/Roda), a desktop for Windows. It keeps
them encrypted on your PC. It checks which program asks for a secret, and lets you say yes or no.

*Ego* is Latin for "I".

Ego has no window of its own. Roda starts it, shows what is in it, and asks you the questions.

> [!WARNING]
> Keep a copy of each important password and key outside Ego. Nobody can open the vault for you: there is no recovery
> key and no export. If you lose the PC, your Windows account or its password, you can lose all the secrets in Ego.

## What is in the vault

At this time, only the chat in Roda uses Ego. It keeps the passwords of your chat accounts and the key to your chat
history there. Ego has names ready for databases, other PCs and AI services, but Roda does not save those in it yet.

Ego does not keep your Windows password or the passwords of websites. Use a password manager for websites.

## Get it

1. Open Roda's settings.
2. Go to **Roda and its parts**.
3. Beside Spoke-Ego, press **Add**. Then press **Download**.

Roda then starts Ego each time Roda starts. You can also download the zip file from the
[releases](https://github.com/Erlbon/Spoke-Ego/releases), but without Roda, Ego trusts no program and does nothing.

You need 64-bit Windows 10 or 11. Windows Hello is optional.

If Ego is not running, Roda saves new secrets in the Credential Manager in Windows. Roda moves them to Ego when Ego runs
again.

## Who can ask for a secret

Only Roda and the Spokes on Ego's list can ask: Garrio, Quaero, Quadrum and Generalmajor. Roda writes that list. Ego
checks the program file of each one, and refuses all other programs and all other computers.

- **Roda** can ask for every secret. It can also save, replace and delete every secret, and change the rules.
- **A Spoke** can ask for the secrets that it owns. Ego refuses the secrets of other Spokes, unless a rule allows them.

A program on the list can still need your permission. Roda then shows **Permission request**, with these buttons:

| Button | What it allows |
|---|---|
| **Allow once** | This program reads this secret one time. Ego asks you again the next time. |
| **Always allow** | This program reads this secret whenever it wants. Ego does not ask you again. |
| **Use Windows Hello** | This program reads this secret only after you confirm with Windows Hello, now and each time. |
| **Deny** | Ego refuses this time. It asks you again the next time. |

If you do not answer in 60 seconds, Ego refuses.

Secrets that Roda moved from the Credential Manager are different: the Spoke that owns them reads them without a question.

> [!WARNING]
> Choose **Always allow** only for a program that you use often. The program can then read the secret when you are not at
> the PC. To stop this, use **Revoke**.

## See and change the permissions

1. In Roda's status panel, click your account picture.
2. Press **Open full window...** to see every secret, its rule and the recent activity.
3. To take a permission back, press **Revoke** beside the secret.

After **Revoke**, Ego asks you again before a program reads the secret. A stricter rule, such as Windows Hello, stays.
**Revoke** does not delete the secret. It also cannot take back a secret that a program has read already. If you do not
trust that program, change the password itself.

**Log intact** means that Ego found no change in the activity log. A harmful program in your account can still fake the log.

## What Ego protects, and what it does not

| Situation | Protected? |
|---|---|
| Somebody takes the disk, or copies the vault, and reads it on another PC | Yes, as long as they do not find out your Windows password |
| Another Windows user on the same PC | Yes, if that user is not an administrator |
| A Spoke asks for a secret of another Spoke | Yes, unless you or Roda gave it permission |
| Somebody uses your PC while you are signed in | Only the secrets with the rule Windows Hello. The **Allow** buttons work for anyone at the PC |
| **A harmful program that runs in your Windows account** | **No.** It can open the vault as you can, or act as a program that Ego trusts |
| A program that has already received the secret | No. Ego cannot control what it does with the secret |
| Loss of the PC, the disk or your Windows account | No. Ego has no copy of your secrets |

The names of the secrets are not encrypted. A person who can open your files can see which accounts you have, which
programs use them, and when.

Ego does not use the internet.

## If you lose something

| What happened | Can you get the secrets back? |
|---|---|
| You changed your Windows password yourself, with the old one | Nothing is lost. |
| Somebody **reset** your Windows password without the old one | This can lock the vault. If you know the old password, change back to it and try again. |
| You lost the Windows account, or installed Windows again | No. A copy of the vault does not open in a new account. |
| You lost the PC, or its disk failed | No. A backup of the vault does not open on another PC. |
| The vault file is damaged, but Windows and your account are the same | Yes, if you have a backup of the vault. |

If you cannot get them back, sign in again with your own copy of the passwords. Without your chat history key, your
encrypted chat history stays closed.

The vault is in `%LOCALAPPDATA%\Roda\Spoke-Ego`. [The vault files](docs/VAULT-FILES.md) tells you what each file is, and how
to back up, restore and start again.

## Help and contact

Questions, bugs and ideas: [open an issue](https://github.com/Erlbon/Spoke-Ego/issues).

Do not post a security problem in public. Write to [erlbon@proton.me](mailto:erlbon@proton.me).

## For developers

- [Developing](docs/DEVELOPING.md): build, tests, releases and command line
- [Threat model](docs/THREAT-MODEL.md): what Ego protects, how, and what stays outside it
- [Interface](docs/INTERFACE.md): the messages between Ego and other programs

## Layout

- `src/Ego.Core` — Envelope encryption (AES-256-GCM + DPAPI), grant policy engine, replay guard, sealed audit log, and shared protocol models.
- `src/Ego.Daemon` — `ego-daemon.exe`: user-SID-locked local named-pipe JSON-RPC server (`StreamJsonRpc`), caller verification (PID → path + SHA-256 manifest), Windows Hello consent, and live revocation notifications.
- `src/Ego.Client` — Named-pipe client library for Roda and Spokes.
- `tests/Ego.Tests` — Cryptographic, tamper-detection, grant, replay, migration, and end-to-end pipe tests.

## Licence

Apache License 2.0, see [LICENSE](LICENSE). For the other parts, see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
