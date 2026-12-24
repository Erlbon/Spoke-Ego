# The vault files

Back to the [README](../README.md).

Ego keeps everything in one folder: `%LOCALAPPDATA%\Roda\Spoke-Ego`. To open it, press **Win+R**, type that path and press
**Enter**. Ego gives only your Windows account access to it. If you remove Spoke-Ego in Roda, this folder stays.

| File | What it is |
|---|---|
| `vault.json` | Your secrets, encrypted. Their names, owners and dates are not encrypted. |
| `grants.json` | The rules: which program can read which secret. |
| `callers.json` | The programs that Ego trusts, each with its path and its hash. Roda writes this file. |
| `audit.jsonl` and `audit.head.json` | The activity log, and its sealed end. They belong together. |
| `daemon.lock` | Stops a second Ego from using the same files. |
| `vault.v1.json` and `grants.v1.json` | Your files as version 0.1.0 left them. Ego made these copies when it moved to the new vault format. |
| Files with `damaged-` and a time in the name | A damaged log or rules file. Ego set it aside so that it could start. |

> [!WARNING]
> Do not change these files by hand. Ego seals `vault.json` and `grants.json`. If you change `vault.json`, Ego does not
> start. If you change `grants.json`, Ego removes all your rules. To go back, restore the files from a backup.

## What is in the activity log

The log has one line for each time that a program reads, saves or deletes a secret, or changes a rule. It also shows
most refused requests, and refused programs. If nobody answers a question in 60 seconds, the log shows `timed_out`. The log never
holds the secrets themselves.

Not everything is in the log:

- When a program looks at the names of the secrets, that is not in the log.
- If Ego refuses a connection again and again for the same reason, the log shows it once a minute at most.

## Stop Ego

Do this before you copy or replace the files.

1. Close Roda.
2. Open Task Manager in Windows.
3. End the task `ego-daemon.exe`.

## Make a backup

A backup helps only on this PC, in this Windows account. It does not open on another PC, or after you install Windows again.

1. [Stop Ego](#stop-ego).
2. Copy the whole folder to a safe place.
3. Start Roda.

Also keep your passwords and your chat history key somewhere else. That is the only copy that works on another PC.

## Restore a backup

> [!WARNING]
> Copy the present folder to another place first. The restored files replace the present ones. You lose every secret, rule and
> log line that Ego saved after the backup. With the copy, you can go back.

1. [Stop Ego](#stop-ego).
2. Copy all the files from the backup into the folder. Replace the files there.
3. Start Roda.

## If Ego does not start

Roda shows **Not running** for Spoke-Ego.

1. Press **Start Spoke-Ego** in Roda.
2. If it stops again, open Event Viewer in Windows.
3. Go to **Windows Logs**, then **Application**. Look for an event with the source `.NET Runtime`. It says why.

| Reason | What to do |
|---|---|
| The vault file was changed, or is damaged | [Restore a backup](#restore-a-backup). |
| Windows cannot open the key of the vault | Your Windows password was reset, or this is a new account. If you know the old password, change back to it. |
| Another Ego is running | End `ego-daemon.exe` in Task Manager and start Roda again. |

If nothing helps, start with an empty vault.

> [!WARNING]
> Rename the folder; do not delete it. Ego then makes a new, empty vault. The secrets in the old folder stay encrypted. If
> the old vault works again later, you can put the folder back. If you delete the folder, the secrets are gone.

1. [Stop Ego](#stop-ego).
2. Rename the folder `Spoke-Ego` to `Spoke-Ego-old`.
3. Start Roda.
4. Save your passwords again.

## If Windows Hello stops working

Ego does not give out a secret with the rule Windows Hello until Windows Hello works again. It also does not let you loosen
that rule. The secret itself is not lost.

Set up Windows Hello again in the Windows settings, under **Accounts**, **Sign-in options**.

## Go back to version 0.1.0

Version 0.1.0 cannot open the new vault format. It can open only the two copies that Ego made at the upgrade.

> [!WARNING]
> Copy the whole folder to another place first. The two copies do not have the secrets and rules that you saved after the
> upgrade. You need the copy of the folder to get those back with a newer version.

1. [Stop Ego](#stop-ego).
2. Delete `vault.json` and `grants.json`.
3. Rename `vault.v1.json` to `vault.json`, and `grants.v1.json` to `grants.json`.
4. Put the program files of version 0.1.0 in place.

Version 0.1.0 then says that the activity log was changed. That is normal.
