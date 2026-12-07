# Detection and acquisition

Run from this directory. `run.py` supports `doctor`, `extract`, `analyze`, and `run`. Live entry point: `acquisition_supervisor.py`. Keep `publish_alerts.py`: its atomic writer is used by the outbox publisher. Do not start its legacy polling mode alongside the supervisor for the same exchange.

See the root [installation](../INSTALLATION.md) and [quickstart](../QUICKSTART.md). See the [detection rule contract](docs/DETECTION_RULES.md), [dataset inventory](docs/DATASET.md) and [AI handoff contract](docs/AI_TRIAGE_CONTRACT.md). Component-specific guides explain individual tools; use the root quickstart for the integrated workflow. The detection-side schema retains legacy `ai_status=not_integrated`, `ai_triage.status=not_integrated` and `purpose=future_local_analyst_assistance` for compatibility; the separate worker supplies current case analysis status. Detection-side output does not itself contain AI triage.

The original recorded PCAPNGs and historical CSVs remain at their tested relative paths. Generated CSVs, live state and alert output are not shipped.
