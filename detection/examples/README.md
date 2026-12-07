# Reference outputs

**Historical offline reference.** These outputs predate the final live AI integration. For current AI case results see `../../demo/`; for commands use the root `QUICKSTART.md`.

`reference/` contains a saved Python analysis of the supplied lab captures and SSH log. The producer is explicitly recorded as `restricted_test_fixture_decoder`, with `canonical_tshark_extraction: false`.

These files show the rule results and evidence format already checked in the build environment. They are not fabricated TShark outputs and are not a substitute for the new full extraction on Ubuntu.

Reproduce this particular reference from `detection/`:

```bash
python3 -m tests.generate_reference
```

Run the Detection Engine with TShark:

```bash
python3 run.py run
```

If TShark is confined by AppArmor, follow the conditional permissions guidance in the root [installation guide](../../INSTALLATION.md). Generated results are saved separately in `alerts/latest/` by default.

The reference AI-related JSON is a detection-side handoff; no model-generated triage is included in these particular reference files.
