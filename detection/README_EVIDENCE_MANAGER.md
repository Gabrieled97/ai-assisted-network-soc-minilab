> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Evidence Manager v0.1.0

The Evidence Manager prepares a bounded offline dataset from explicitly selected, completed Network Collector sessions and an optional snapshot of committed SSH Log Collector chunks. It does not start capture, change detection rules, publish alerts, or delete original evidence.

## Requirements

- Linux, Python 3.10+, `mergecap` (Wireshark suite).
- Network Collector v0.1.0 completed sessions and, optionally, SSH Log Collector v0.1.0 manifests.
- Evidence and output directories owned by the lab user. TShark must be permitted to read the generated PCAPNG paths (see the existing lab AppArmor rule).

## Installation and smoke test

From `detection/`, run `python3 -m unittest -v test_evidence_manager`. These unit tests simulate merging; they do not validate actual PCAPNG encoding or Mergecap behaviour.

```bash
python3 evidence_manager.py --session live/captures/session_20261204T122211Z_8ad9e6f7 --ssh-root live/ssh_logs
```

Use the printed batch directory for `capinfos -c <batch>/raw/traffic_merged.pcapng` and subsequent offline analysis. The session path above is an example from the lab. Repeat `--session` to explicitly include more than one completed session. Omit `--ssh-root` to prepare a network-only dataset. Use `--output-root` to change the default `live/evidence_batches` destination.

## Output

Each successful invocation creates a separate `batch_*` directory, with `raw/traffic_merged.pcapng`, copies of committed SSH chunks in `raw/`, and `evidence_manifest.json` outside `raw/`. The manifest records source paths, SHA-256 digests, source manifest hashes, and the derived merged capture hash. Copies are verified before use. Unregistered PCAPNGs or incomplete capture sessions are rejected. Uncommitted SSH chunks are not consumed. A failed operation does not publish a ready batch. Temporary capture copies are removed after the merge; originals remain in their collector directories.

## Limitations

Standalone invocation selects explicit completed sessions. It includes all committed SSH chunks from the specified manifest snapshot unless a temporal interval is selected by the integrated runner; see [SSH temporal selection](README_SSH_TEMPORAL_WINDOW.md). Network and SSH timestamps may not overlap; the manifest marks temporal alignment as unvalidated. Do not treat this smoke test as proof of time correlation or full live coverage. Overlapping inputs may produce repeated events in later analysis runs; cross-batch alert deduplication and packet-level source mapping are not implemented. Merged frame numbers may differ from original frame numbers. Hash checks establish consistency with local manifests, not authenticity against a malicious writer able to modify both evidence and manifests. The stage directory is published by rename on the local filesystem; power-loss durability is not guaranteed. Storage retention and detection scheduling remain separate tasks. Keep original captures and manifests for traceability. No production accuracy claims are made.
