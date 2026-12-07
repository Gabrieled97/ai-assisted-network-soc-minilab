# Automated Pipeline — Handoff v0.1.0

The handoff connects completed Detection Engine snapshots to the Windows local Ollama worker. The acquisition supervisor and outbox publisher automate the live-lab handoff. This component is not a production-ready message broker.

## Components

- `publish_alerts.py`: Python 3.10+ standard-library-only publisher; watches a completed `triage_input.json` and publishes immutable snapshots into a shared `inbox/` using SHA-256 filenames and atomic rename. Original source is not modified.
- `triage_worker.py`: consumes the inbox, archives original snapshots on Windows, prepares cases with the unchanged correlation and benchmark v0.4.5 modules, and generates the single Recommended Action with prompt v0.6.6 and the fixed local Qwen3 model. Pending reports exist before the AI request. The worker does not execute recommendations.
- `test_pipeline_handoff.py`: six offline integration tests. The original 17 benchmark unit tests and both datasets are included to make testing reproducible. Mocked API responses do not establish actual model performance.

## Setup and use

Follow the [installation](../INSTALLATION.md) and [quickstart](../QUICKSTART.md) for the integrated repository. Use a dedicated shared exchange and separate Windows local state. With Ollama running, start the worker from the repository root:

```powershell
python -B triage\triage_worker.py --exchange C:\SOC-LAB\pipeline_exchange --state triage\pipeline_state
```

Use the explicit detection-side publisher for offline replay or the acquisition supervisor for live collection. Do not start a legacy polling publisher alongside the supervisor for the same exchange. Review the generated case reports under `triage/pipeline_state/cases/`. Results with `checks_passed` still require human review. Reports with `technical_error` or `checks_failed` do not expose an AI recommendation; an input inconsistency produces `input_rejected` without an AI call.

## Failure handling and scope

- Exact snapshot bytes are archived under `batches/<sha256>/triage_input.json`. Repeated identical batches and repeated case IDs across batches are deduplicated. Correlation is within a snapshot; cross-capture/cross-snapshot correlation is deliberately excluded. New grouping may yield a new case ID even when a member was seen before.
- The worker serializes its work with an OS lock. AI technical errors are retried after at least 60 seconds, up to three recorded attempts; `--retry-errors` can explicitly retry exhausted technical errors on startup. A crash during a pending attempt can cause re-generation; prior attempts remain on disk. Invalid output is retained for review, not retried automatically. No model switching occurs.
- The publisher polls the latest completed file. It does not guarantee delivery of intermediate snapshots overwritten between polls. The live supervisor uses the separate outbox publisher after a completed session. Original input PCAPNG/SSH logs are not modified by the worker.
- The shared inbox is a trusted lab transport, not authenticated messaging. SHA-256 verifies consistency, not sender identity. Protect shared folder permissions. Local disk use grows; there is no automatic deletion or retention policy in this stage.
- Ollama is accessed only at `http://127.0.0.1:11434`; model availability is checked before generation. The original benchmark guardrails and format validator are reused. They do not establish factual accuracy or resistance to every prompt injection.
- Linux local filesystem tests are not proof of VirtualBox shared-folder atomic rename behavior or Windows locking behavior. See the recorded lab results in [validation](../docs/VALIDATION.md).
