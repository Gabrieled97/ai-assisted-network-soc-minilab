> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Continuous Acquisition v0.1.0

Bounded parallel acquisition and analysis for the isolated SOC lab. The orchestrator, evidence manager and window manager are included in this repository.

## Run

From `detection/` in the repository, run:

```sh
python3 -m unittest -v test_continuous_acquisition
python3 continuous_acquisition.py --policy lab-exact-candidate
```

Defaults: one Dumpcap process, six 30-second rotations (or earlier size
rotation), groups of two closed files, one serial analysis worker, SSH polling
roughly every five seconds, state `live/continuous_test`. No publication.
The original collector remains bounded. A file is eligible only after Dumpcap's
close notification has been registered in its atomic manifest. The adapter
copies and verifies the registered files; each sealed group contains an immutable
source-manifest snapshot and declares `dumpcap_exit_code: null`, because closing
a group is not equivalent to ending the collector process. Group boundaries are
nominal registration timestamps. The existing window planner selects earlier
sealed groups for context. The analysis worker verifies the evidence, runs the
scheduler and commits the outbox. The supervisor continues collecting while
analysis runs. The final group can be analyzed after the collector exits.

The manifest `live/continuous_test/runs/run_*/continuous_manifest.json` records
actual analysis start times and whether the collector process was running at
those times. An active process is not proof of no packet loss. Compare with
Dumpcap's final counters. Group inputs can overlap and packet counts across
analysis groups must not be summed as unique packet totals.

## Testing

Five automated tests exercise real Python modules using simulated external tools:
parallel processing and persistent deduplication, collector failure, analysis
failure, invalid group size, and closure/integrity checks. The offline acquisition suite uses simulated external tools. See the [validation summary](../docs/VALIDATION.md) for the separate real-lab validation.

## Limitations

No indefinite service, no automatic retention, no hard disk quota, no zero-loss
guarantee. Original captures and copies are retained. The capture deadline bounds
the collector; analysis may continue afterwards (existing per-tool timeouts).
Supported SSH password records are selected from committed chunks using the nominal UTC window; late arrivals and clock gaps remain possible. See [SSH temporal selection](README_SSH_TEMPORAL_WINDOW.md). Nominal coverage is not measured packet
coverage. Candidate suppression is optional and is not proof of event identity.
On collector or analysis failure, the run is marked failed; already committed
groups remain for inspection and an active analysis may finish during shutdown.
No automatic recovery of failed or interrupted runs, no delivery acknowledgement,
no publication. Do not run two collectors on the same interface for this test.
