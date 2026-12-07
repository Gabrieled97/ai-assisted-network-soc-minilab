> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# SSH Temporal Window v0.1.0

The continuous acquisition runner v0.1.1 uses the existing window plan's requested UTC interval `[start, end)` (maximum configured lookback, currently 180 seconds). The SSH rule itself is unchanged: two failed password authentications within its configured 60-second window. The selection only includes password records supported by the existing engine parser, including accepted records and original duplicate lines. Original SSH collector chunks are not changed. The sequential orchestrator's existing behavior is unchanged; its `prepare_checked` helper now has an opt-in `filter_ssh` argument.

## Provenance

Evidence Manager v0.1.2 copies and verifies each committed chunk before parsing. Filtered copies are written into `raw/window_*.log`; empty results do not produce a raw log. `evidence_manifest.json` lists the actual raw files in `ssh_chunks`, and `ssh_temporal_selection.source_chunks` records original filenames, hashes, original byte offsets, and the mapping from derived line numbers to original line numbers and absolute source offsets. `counts` distinguishes selected, before-window, at/after-window and ignored non-authentication lines. The scheduler verifies the derived raw files as usual. The original source chunks remain in the collector state. The continuous manifest includes selection counts for each group. The final group is submitted after collector completion and final SSH drain. An extra SSH poll is performed before submitting each earlier group.

Only explicit-offset ISO timestamps supported by the engine (including six fractional digits) are allowed for live password authentication records. Invalid supported-authentication lines and legacy password records fail closed; offline legacy parsing remains unchanged. Other lines are ignored for detection and remain in original chunks. Do not delete the source chunks if you need the original evidence.

## Validation

Run `python3 -m unittest -v test_ssh_temporal_window`. Seven tests cover interval boundaries, timezone offset conversion, duplicate line preservation, source-byte mapping, actual SSH detection, empty selection, out-of-order input, malformed and legacy input, tampering, and invalid bounds. Regression checks: 11 Evidence Manager, 15 Window Manager, and 5 Continuous Acquisition tests. The merge/capture/engine process integration tests use simulated tools; the SSH parser and SSH detector in the new tests are real.

## Live test

`python3 continuous_acquisition.py --state-root live/ssh_temporal_test --policy lab-exact-candidate`

Generate two failed password attempts on the isolated Ubuntu lab SSH service from Kali during the first group. Inspect `continuous_manifest.json` and the referenced batch `evidence_manifest.json`, then the scheduled report. Publication is disabled. A new state root initializes at the end of auth.log and does not backfill historical records. No actual password should be stored in a test record.

## Limitations

The UTC interval is nominal, based on collector timestamps, not proven network coverage. Logs are selected from committed snapshots; delayed logging, clock drift, partial records, or events at/after the final cutoff can be missed until a later window, with no guaranteed late-arrival recovery. Older chunks are scanned for each analysis; no retention or permanent capture service is implemented. No claim of complete SSH authentication coverage (other authentication methods are not analyzed). No automated source-to-derived proof beyond the local manifest and recorded hashes; an attacker with write access to the state is outside the lab integrity model. Filtering does not prove that the PCAP and log clocks are synchronized. The maximum capture count is unchanged.
