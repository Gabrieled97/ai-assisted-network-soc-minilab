> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Acquisition Supervisor v0.1.0

The supervisor repeats the existing bounded parallel acquisition runner (v0.1.2) with one state root, one configuration snapshot and the existing per-state exclusive lock. It preserves captured files, sealed groups, evidence batches, log chunks, reports and the SQLite history. No system service or external dependency is installed. Run only one collector stack on the lab interface; the lock is per state root, not global.

## Usage

From the Detection Engine project directory:

```bash
python3 -m unittest -v test_acquisition_supervisor
python3 acquisition_supervisor.py --sessions 2 --duration 5 --max-files 4 --group-files 2 --policy lab-exact-candidate
```

The default state directory is `live/supervisor_test`. The default is one session, six 30-second captures and two files per analysis group. For repeated operation, explicitly pass `--sessions 0` to repeat until stopped, a limit is reached, or an error occurs. Use Ctrl+C to request shutdown. An active analysis may finish before the process exits. An interrupted or failed session is retained, not automatically recovered. Do not start another collector before checking that the previous one has stopped.

`--state-limit-mib` defaults to 4096 MiB (4 GiB) and `--free-reserve-mib` defaults to 2048 MiB (2 GiB). The state limit is checked against logical sizes of regular files below the selected root. The reserve uses filesystem free space. Checks run before each session, at polling boundaries, before sealing and before analysis, and after sessions. Session admission requires extra headroom equal to twice the configured maximum capture size times the number of capture files. This is a conservative capture-copy estimate, not a bound for all derived evidence. Limits are soft stop thresholds, not filesystem quotas: writes already in progress, temporary files, filesystem overhead and external processes may cause overshoot. Scanning many retained files can be expensive. The exchange folder and other state roots must be monitored separately.

The following intentional admission rejection exercises the state limit without creating a capture session (default capture headroom is 120,000,000 bytes):

```bash
python3 acquisition_supervisor.py --state-root live/supervisor_test --sessions 1 --state-limit-mib 64 --policy lab-exact-candidate
```

Expect `Status: stopped_disk_limit` and exit code 2. A supervisor manifest is still created. No evidence is deleted. This is not a real disk-filling test.

Optional publication: pass `--exchange /media/sf_SOC-LAB/pipeline_exchange_test` to an already existing directory on the mounted shared folder. Publication runs after a completed session, using the existing verified Outbox Publisher. It is disabled by default. A file present in the inbox is not a worker acknowledgement. Publication failures stop the supervisor and retain the queue. Do not use the test exchange for the operational worker unless explicitly testing it.

## Results and limitations

`supervisor_runs/run_*/supervisor_manifest.json` references each continuous acquisition run, records session status, publication results (if enabled), configuration hash and the latest successful disk check. The underlying continuous acquisition manifests retain group-level reports, nominal coverage gaps and outbox decisions. The supervisor stops on failures rather than restarting a failed session automatically. `stopped_by_user` is a requested stop, not proof that every captured packet was analyzed.

The eight new tests cover two sessions with shared state, size admission rejection with evidence preservation, free-space rejection, simulated mid-session disk pressure, stop requests, collector failure, idempotent publication and symlink rejection. Twelve focused regression tests cover continuous acquisition and SSH temporal selection. Capture, merge and engine subprocesses in integration tests are simulated; the SSH temporal tests also exercise the real parser/detector. Real VM validation is required.

This is a repeated-session lab runner, not a lossless permanent capture service. The collector runs concurrently with analysis inside each session, but waits for analysis to finish (and optional publication) before the next capture session begins. Gaps between sessions, clock drift, packet drops, late SSH log arrivals and deduplication ambiguity remain possible. No retention deletion, automatic archival, global quota, crash recovery, service installation or worker acknowledgement is implemented. Evidence provenance depends on retained originals. The state may eventually reach its limit, at which point an operator must preserve/export evidence and choose a new state root or adjust capacity. The window history and deduplication history do not carry over to a fresh state root.
