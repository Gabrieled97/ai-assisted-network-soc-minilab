> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# SSH Log Collector v0.1.0

Stage 2 of the Automatic Capture Engine for the isolated Ubuntu SOC lab.
This component collects original log bytes. It does not interpret SSH events,
change detection rules, publish alerts, or call an AI model.

## Requirements

- Linux, Python 3 (standard library only), a local filesystem for collector state.
- Read access to `/var/log/auth.log` (the lab user already belongs to `adm`).
- No root access, network access, or new packages are required.

## Run

From the Detection Engine project directory:

```bash
python3 -m unittest -v test_ssh_log_collector
python3 ssh_log_collector.py --once
```

The first invocation initializes a persistent cursor at the end of existing
complete lines. An unfinished final line is retained for collection when it
becomes complete. Existing complete lines are not imported by default. To
explicitly import historical lines, use `--from-start` with a fresh `--root`.
The flag does not reset an existing cursor.

Open a new SSH session to the Ubuntu VM, then run `--once` again. The new
complete lines should be registered. A further poll without new activity should
not duplicate them. For continuous collection:

```bash
python3 ssh_log_collector.py --interval 5
```

Stop with Ctrl+C. Each poll reads up to 1 MiB; unfinished lines are not committed.
The source is opened read-only. The collector stores all new complete auth.log
lines (including administrative access and non-SSH messages) without filtering
or rewriting them. The Detection Engine will interpret the supported SSH
password-authentication messages in a later integration stage.

## Evidence and checkpoint

Default output: `live/ssh_logs/`.

- `ssh_manifest.json`: source path, inode/device, next byte offset, preceding
  byte-anchor hash, registered chunks and rotation records.
- `auth_*.log`: immutable byte-exact chunks of complete lines; each registered
  chunk records its SHA-256, byte length, line count, offsets and UTC registration
  time. Registration time is not the event time.
- `.collector.lock`: serializes poll transactions on Linux.

A chunk is written and synced before the atomic manifest commit. If interruption
occurs between the two, the cursor is not advanced; an identical retry reuses
an existing chunk. A retry with additional bytes can leave an orphan file.
Consumers must use only manifest-registered chunks, never glob every `.log`
file in the collector directory. The manifest is the checkpoint; do not edit or
remove it while collecting. Original source logs are never modified.

## Rotation and limitations

Supports ordinary rename/create rotation if the previous inode is still
available as readable `auth.log.1`. The old file is drained before the cursor
switches to the new inode. Assumes the old writer has stopped by that switch.
Missing, compressed or multiply rotated unread data, an unfinished old tail,
and detected truncation/rewrite cause an explicit error without silently
resetting the cursor. The preceding-byte hash and size checks are not a complete
proof against copytruncate, inode reuse or arbitrary rewrites. The collector is
not a general-purpose lossless log shipping service. Investigate an error and
preserve available evidence before starting a new state directory.

The free-space reserve is a preliminary guard, not a hard storage quota. No
retention/deletion, cross-chunk detection window, live scheduling, network
correlation, or alert deduplication is implemented here. Continuous monitoring
and rotation behavior still need to be validated on the actual lab. Raw logs
may contain usernames, IP addresses and other sensitive values; review before
publishing any samples.
