> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Alert Outbox v0.1.0

Linux-only, standard library (SQLite). Requires the existing Alert Deduplicator v0.1.0 and its test module. It stages local publication snapshots; it never sends them to the shared folder or calls the AI.

## Run

```sh
python3 -m unittest -v test_alert_outbox
python3 alert_outbox.py --input path/to/triage_input.json --state live/outbox_test --policy lab-exact-candidate
```

Use a separate local state directory for tests and future live data. The default policy `keep` queues all observations from distinct reports. `lab-exact-candidate` is an explicit lab-only policy: hold an alert if exactly one prior queued observation and exactly one current observation share its versioned fingerprint. Ambiguous matches are kept. Policy and fingerprint version are fixed for the lifetime of a state directory. Identical report bytes are registered only once; a repeated invocation returns its original decision with `replay: true`.

The SQLite database stores original report bytes, observations, decisions and pending payload bytes in a single transaction. A held observation is not deleted. The outbox contains content-addressed JSON files for queued alerts only, with the allowed evidence IDs restricted to the queued alerts. No empty payload is created. Export happens after database commit; rerunning recreates missing files. Existing mismatched files are rejected. Keep the database and outbox on the local Linux filesystem, not the VirtualBox shared folder. Publication is performed by the separate Outbox Publisher; delivery acknowledgement is not implemented. The queue retains staged files and does not implement retention or a disk quota. A replay returns the original queued count, not the number of newly staged alerts. Do not mix test and live state.

## Limitations

Fingerprint equality is not proof of identical underlying packets. A changed threshold-crossing evidence set may create a new key. The optional lab policy can hold distinct indistinguishable events, or miss duplicates. Every original report and every decision remains in the database. The source evidence verification marker is checked, but raw PCAP/log evidence must already have been independently verified by the scheduler. No new cross-batch case correlation is implemented; holding a member of a potential new correlation pair can change grouping by the existing worker. This module does not claim delivery, only local staging. Use the separate Outbox Publisher and keep test and live state separate. A database backup must use SQLite's backup mechanism or be taken while no process is writing.

## Validation

14 unit tests cover replay, candidate matching, ambiguous matches, changed evidence, filtered evidence IDs, empty reports, policy mismatches, preservation of originals, export recovery, tampered files and conflicting alert IDs. An additional integration test used the original six-alert dataset: first staged ICMP only, then the full dataset (five alerts staged, one held); the existing Publisher and Triage Worker ingested five cases in total in a temporary directory, without AI inference.
