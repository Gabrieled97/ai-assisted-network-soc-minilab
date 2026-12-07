> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Detection Scheduler v0.1.0

The scheduler runs the existing Detection Engine (v0.1.2) on one explicitly
selected Evidence Manager batch. It is an offline integration step, not a
continuous scheduler yet. No detection rules are changed.

## Run

From the project directory on Ubuntu:

```bash
python3 -m unittest -v test_detection_scheduler
python3 detection_scheduler.py --batch live/evidence_batches/batch_ID
```

Optional arguments: `--config PATH` (defaults to `config/lab.json`),
`--tshark EXECUTABLE` (defaults to `tshark`), `--timeout SECONDS` (default 300,
range 1–3600). A minimum of 512 MiB of free disk space is checked before a run;
this is a reserve check, not an output size quota.

## Evidence and output

The input must have a ready `evidence_manifest.json` and a `raw/` directory
containing exactly the registered merged PCAPNG and SSH chunks. File sizes and
SHA-256 hashes are independently verified before and after the analysis. The
configuration is copied to the run directory and hashed. The scheduler calls
`run.py run` without a shell and uses separate output and processed directories.
It checks that the four expected reports exist, that their alert lists agree,
that the engine reports successful evidence verification, and that the
extraction manifest matches the verified input files.

Each invocation produces a new `scheduled_runs/run_ID/` under the batch:

- `scheduler_manifest.json`: run status, input/output hashes and counts;
- `config.json`: configuration snapshot;
- `engine_stdout.txt`, `engine_stderr.txt`: execution logs;
- `processed/`: TShark extraction output;
- `alerts/`: the existing four engine reports.

Only `status: complete` in the scheduler manifest indicates a completed run.
A failed or interrupted run may contain partial outputs. Never publish those.
A process killed abruptly may leave a `running` marker; treat it as incomplete.
Existing manual reports and previous scheduled runs are not overwritten.

## Tests and limitations

The 12 automated tests use a mocked Detection Engine subprocess. Real TShark
integration must be tested on Ubuntu. The scheduler does not establish temporal
alignment, select rolling windows, suppress cross-batch duplicates, run in a
continuous loop, or publish anything to the Windows worker. Repeating a batch
intentionally creates a distinct run. SHA-256 checks establish consistency with
the manifest, not authenticity. The timeout bounds the direct subprocess;
it is not a full process-tree supervisor. The input batch is assumed to be
controlled by the lab user and not concurrently edited by other processes.
No automatic retention or deletion is performed.
