> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# SOC Orchestrator v0.1.0

A sequential bounded acquisition and analysis cycle. For the main live workflow use the acquisition supervisor, which analyzes sealed groups while capture is active.

## Requirements

All required modules are included under `detection/`. The `test_alert_deduplicator.py` module supplies a synthetic alert fixture to the tests.
Linux, Python 3, Dumpcap, Mergecap, TShark and access to `/var/log/auth.log` are
required. Keep the existing AppArmor read rule for `project/live/**.pcapng` and
run as the ordinary lab user. No new Python packages are needed.

## Installation and first run

```sh
cd ~/ai-assisted-network-soc-minilab/detection
python3 -m unittest -v test_soc_orchestrator
python3 soc_orchestrator.py --policy lab-exact-candidate
```

The default state directory is `live/orchestrator_test`, independent of all
previous test and production state. The default cycle captures three files,
rotating after 30 seconds or 10,000 kB, on enp0s3. It polls SSH before and during
the capture and drains new complete lines after the session finishes. Initial
SSH collection starts at the last complete line, not at the start of the log.
The state persists across invocations. With the default light-traffic settings,
the acquisition portion lasts approximately 90 seconds.

A cycle selects previous completed network sessions using the longest configured
rule window, records gaps, verifies and merges the selected captures and copies
committed SSH chunks, invokes the Detection Scheduler, verifies the completed
report and stages its alerts in the SQLite-backed outbox. The configuration is
snapshotted for each cycle. No publishing is performed by default. `--cycles 2`
can run two sequential cycles; `--cycles` accepts 1 through 10. Only one
orchestrator may use a state root at a time. Do not separately start collectors
or a publisher against that same root while running this program.

`--policy keep` (default) does not suppress fingerprint candidates; the explicit
`lab-exact-candidate` policy holds unambiguous exact fingerprint candidates in
local history. The policy cannot be changed in an existing outbox database.
Use a fresh dedicated state root beneath `live/` to change it.

## State and verification

- `captures/session_*/capture_manifest.json`: original capture inventory.
- `ssh_logs/ssh_manifest.json`: committed log chunks and cursor.
- `evidence_batches/batch_*/window_plan.json`: selected sessions and nominal gaps.
- `evidence_batches/batch_*/scheduled_runs/run_*/alerts/`: existing engine reports.
- `alert_state/history.sqlite3` and `alert_state/outbox/`: original reports,
  decisions and queued payloads.
- `cycles/cycle_*/orchestrator_manifest.json`: stage, references, counts,
  configuration hash and outcome.

The final console output includes the exact manifest path, status, packet count,
alert count, outbox decision counts, publication status and nominal gap count.
If a stage fails, the cycle stops, records the error and retains its state.
The manifest is not a guarantee of crash recovery. Inspect incomplete cycles
before restarting. Ctrl+C attempts to stop the collector gracefully; do not
use forced process termination. No automatic deletion is performed.

## Optional publication (only after the local integration test)

Specify `--exchange /media/sf_SOC-LAB/pipeline_exchange_test` to enable publication
explicitly. The exchange must already exist inside a mounted shared directory
(default mount `/media/sf_SOC-LAB`). The publisher rechecks the mount and verifies
committed outbox bytes. It may send previously queued local payloads too. Use
an isolated exchange and state root for tests. The default invocation does not
publish, does not call Ollama, and does not start the Windows Triage Worker.

## Known limitations

- The existing evidence/window managers work with completed sessions. Capture
  is **not active during evidence preparation, detection or publication**;
  sequential cycles have blind intervals. For bounded parallel capture and
  analysis, see [Continuous Acquisition](README_CONTINUOUS_ACQUISITION.md).
- The network window covers whole completed sessions, not packet-time slices.
  Nominal gaps do not establish packet loss, and nominal coverage is not proof
  of packet-level completeness.
- All committed SSH chunks in the local state are copied, not a time-filtered
  selection; admin/host-only events are not filtered. Do not interpret this as
  verified network/SSH temporal alignment or destination attribution.
- Candidate suppression is lab-specific and may miss changed threshold crossings
  or match indistinguishable metadata. Original evidence and decisions remain.
- No retention, delivery acknowledgement, crash-resume automation, service
  supervision or cross-batch case correlation. This is a bounded integration pilot.
- Nine orchestration tests exercise the real Python module chain with simulated
  external capture, merge and detection processes; the mount check is mocked
  for the publication success case. They are not real packet-analysis tests.
