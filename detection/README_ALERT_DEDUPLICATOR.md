> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Alert Deduplicator v0.1.0

Preview-only candidate comparison for Detection Engine v0.1.2 schema 1.0. No third-party Python dependencies.

```sh
python3 -m unittest -v test_alert_deduplicator
python3 alert_deduplicator.py --input path/to/triage_input.json
python3 alert_deduplicator.py --input path/to/new/triage_input.json --previous path/to/old/triage_input.json
```

Repeat `--previous` to compare against several prior reports. The JSON result is printed to stdout; the input reports are never rewritten. `new_candidate` means no matching fingerprint was found in the supplied history or earlier alerts in the current report. `duplicate_candidate` means an exact fingerprint match was found. Report hashes and matching original alert IDs are retained for audit.

The versioned SHA-256 fingerprint includes rule, endpoints, severity, exact decimal epoch timestamps, threshold/window settings and the sorted multiset of primary evidence fields. Capture names and hashes, frame numbers, stream numbers and generated IDs are excluded because they can change after a merge. HTTP exchanges include request/response epochs and application fields. SSH fingerprints use failed authentication records, not optional packet connection context. Existing engine evidence-verification markers are required; this module does not independently verify original raw evidence.

## Limitations

This is not a publishing filter or a durable registry. Candidate equivalence is not proven event identity: different packets may have indistinguishable retained fields, and an overlapping activity can produce a different threshold-crossing evidence set. Changes in HTTP reconstruction can also change the key. Original reports and evidence must be retained. The SQLite outbox applies the optional lab candidate policy separately and retains original observations. Do not suppress alerts solely on this standalone preview.
