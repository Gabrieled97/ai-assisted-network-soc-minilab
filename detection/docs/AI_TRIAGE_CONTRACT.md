# Local AI triage handoff contract

The Detection Engine creates evidence-linked alerts and `triage_input.json`. It does not invoke a model. Legacy detection-side fields such as `ai_status=not_integrated` describe that stage only; the separate Windows worker provides the implemented local AI analysis.

The worker retains original detection records, derives deterministic case facts, applies within-snapshot correlation and validates the input. Raw evidence text (URI strings, usernames, User-Agent headers and logs) is untrusted and is not forwarded as free-form model instructions. The model receives aggregate facts and validated network identifiers. It supplies one recommended read-only investigative action per case. Python owns detection, severity, correlation and factual summaries.

Input inconsistencies may be rejected before inference. Technical failures or invalid output are retained for review; automatic checks cannot establish correctness or safety. Successful generated recommendations remain `pending_human_review`. No recommendation is executed automatically.

See [architecture](../../docs/ARCHITECTURE.md), [worker guide](../../triage/README_PIPELINE.md) and [benchmark report](../../benchmarks/BENCHMARK_REPORT.md).
