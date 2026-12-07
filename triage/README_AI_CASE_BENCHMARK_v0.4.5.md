> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# AI-Assisted Network SOC MiniLab — Recommended Action benchmark v0.4.5

This standalone Windows-side benchmark evaluates the recommended-action model contract. It does not start capture, scheduling or the dashboard.

## Run on Windows

The harness and two JSON datasets are included in `triage/`. Python standard library only; no pip dependencies. Start Ollama and install the `qwen3:4b-instruct` model as documented in the root installation guide. From `triage/` in PowerShell, run (the dry run does not require Ollama):

```powershell
python -m unittest -v
python -B ai_benchmark_v0.4.5.py --dry-run --prompt soc_action_prompt_v0.6.6.txt
python -B ai_benchmark_v0.4.5.py --model qwen3:4b-instruct --input triage_input.json --prompt soc_action_prompt_v0.6.6.txt --num-predict 256 --num-ctx 8192
```

Optional independent synthetic dataset (one deliberately inconsistent ICMP case is rejected; exit code 1 is expected for that dataset):

```powershell
python -B ai_benchmark_v0.4.5.py --input triage_validation_v1.json --prompt soc_action_prompt_v0.6.6.txt
```

To test one case: `python -B ai_benchmark_v0.4.5.py --case SSH-001 --prompt soc_action_prompt_v0.6.6.txt`. To run offline without calling the API, use `--dry-run`.

## Contract

Python sends aggregate case facts and validated network identifiers, not raw headers, paths, usernames, or log text. Original evidence and timestamps are retained separately. The model generates exactly one free-text `recommended_action` field. There are no enumerated action choices. The model is prompted for a single concise read-only investigative action. JSON structure, nonempty string, single-line and maximum 400 characters are checked. The exact model response is preserved. These checks do **not** certify semantic accuracy, usefulness, safety, or whether the sentence contains multiple actions. The human analyst must assess them. No generated instructions are executed. Treat output as untrusted text when rendering it in any future UI; never interpret it as HTML or shell commands.

## Outputs

Each run creates a unique folder under `benchmark_results` and retains the original input, prompt, correlation manifest, `benchmark_report.json`, `human_review.md`, and case folders. Each case has `case_original.json`, `case_facts.json`, `ai_input.json`, `request.json`, `system_prompt.txt`, `evaluation.json`, and `case_report.json`; when received, the raw API response and raw generated text are stored as `api_response.json` and `ai_report.txt`. Reports keep Python's measurements and summary separate from `ai_recommended_action`. Invalid or unavailable AI results leave that field null. The original cases and reports are prepared before the API preflight. Inconsistent inputs are not sent to Qwen. Valid-format recommendations are always `pending_human_review`.

## Verification

Offline tests cover actual datasets, correlation, evidence preservation, schema checks, prompt-input isolation, API errors, model identity and a mocked complete run. The real lab dry run yields six detections and five cases. The synthetic dry run yields four prepared cases and one rejected inconsistent ICMP case. Mocked responses are not model-generated recommendations. Real local experiments are summarized in the [benchmark report](../benchmarks/BENCHMARK_REPORT.md). New benchmarks are optional. Review generated recommendations for grounding, one concrete non-destructive investigative action and usefulness. Keep raw experiment artifacts local.
