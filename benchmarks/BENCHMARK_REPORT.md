# AI benchmark results — v1.0.0

## Scope and provenance

This report summarizes 21 recorded local AI experiments, including four runs using the final benchmark harness. All 21 reports have status `completed`; this is not equivalent to every case passing. No new model inference was performed. The benchmark tasks, output contracts, input datasets, token budgets and checks changed over time; aggregate pass rates across versions are not comparable. Raw experiment archives are not distributed.

## Initial controlled comparison (v0.2.0)

Same six-alert lab input, prompt digest, temperature 0.1, seed 42, context 4096 and output budget 1024. Times are elapsed report start-to-finish, not packet-to-alert latency.

| Model | Passed | Warnings | Failed | Technical errors | Wall time (s) |
|---|---:|---:|---:|---:|---:|
| `qwen3:4b-instruct` | 0 | 5 | 1 | 0 | 547.1 |
| `phi4-mini:3.8b` | 4 | 0 | 2 | 0 | 351.6 |
| `gemma4:e2b-it-qat` | 0 | 0 | 3 | 3 | 405.8 |

Phi-4 had the shortest measured elapsed time and most strict passes in this initial comparison. Qwen was selected for subsequent iterative engineering, not because this experiment established superior model quality. No equivalent final v0.4.5 run of Phi-4 or Gemma is available in this archive.

## Contract evolution

- v0.1–0.3: long generated reports, JSON/length constraints and changing prompt/profile designs.
- v0.4.0–0.4.3: correlated cases, still significant validation failures.
- v0.4.4: structured selection reached five strict passes; 14 of 15 field choices matched the deterministic Python baseline (classification, hypothesis, action across five cases). Only one action differed, so the added value of identical choices was not established.
- v0.4.5: Python owns facts and case assembly; AI supplies only a read-only recommended action. The production worker explicitly uses prompt v0.6.6; the standalone benchmark CLI still defaults to v0.6.5, so use `--prompt soc_action_prompt_v0.6.6.txt` for reproduction.

## Final v0.4.5 runs

| Run ID | Prompt | Dataset | Passed | Rejected before AI | Sum of per-case wall times (s) |
|---|---|---|---:|---:|---:|
| `20261203T204457Z_ykciwgfm` | 0.6.5 | Lab | 5 | 0 | 90.493 |
| `20261203T205112Z_2g57hrvx` | 0.6.5 | Synthetic | 4 | 1 | 38.996 |
| `20261203T205339Z_pcgjoc7a` | 0.6.6 | Synthetic | 4 | 1 | 64.152 |
| `20261203T205519Z_xphifof2` | 0.6.6 | Lab | 5 | 0 | 68.793 |

All eight saved input/prompt digests for these four runs match the corresponding files. With prompt v0.6.6, nine generated actions passed automated checks and one inconsistent synthetic case was rejected before generation (8 declared ICMP requests vs 7 evidence records). The reports retain `pending_human_review` for generated actions.

### Evidence-grounding limitations

- With v0.6.5, the lab HTTP recommendation introduced Mozilla/5.0 although the original evidence recorded curl/8.21.0. Two synthetic recommendations also introduced unsupported user-agent claims (a browser string in the service case and Nmap text in the HTTP case). All passed formal checks.
- With v0.6.6, the synthetic port scan action contains the malformed range `198.51.10-198.51.100.19`; formal checks did not reject it. The lab HTTP recommendation is less specific than ideal. Some outputs also repeat identifiers despite the prompt asking not to repeat them.
- These examples were identified by comparing saved recommendations and evidence, not by a completed independent analyst scoring exercise. The archived human-review forms are pending. Do not equate automatic checks with factual accuracy, usefulness or security guarantees. No recommendation is executed.

## Selected release configuration

- Model: `qwen3:4b-instruct` (4B, Q4_K_M), digest `0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0`.
- Context budget 8192; generation budget 256; temperature 0.1; seed 42.
- Local Ollama endpoint, deterministic detection and correlation, no autonomous response.
- Selection is a practical engineering decision for this lab, not a statistically established ranking of language models.

## Complete saved-run index

Wall time below is elapsed start-to-finish for the entire run. The same cases are reused across experiments; counts must not be interpreted as independent samples.

| Archive / run | Version | Model | Planned | Pass | Warn | Fail | Technical error | Input rejected | Wall s |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| benchmark_qwen_v0.1.zip | 0.1.0 | qwen3:4b-instruct | 6 | 0 | 6 | 0 | 0 | 0 | 561.2 |
| benchmark_qwen_v0.2.zip | 0.2.0 | qwen3:4b-instruct | 6 | 0 | 5 | 1 | 0 | 0 | 547.1 |
| benchmark_phi4_v0.2.zip | 0.2.0 | phi4-mini:3.8b | 6 | 4 | 0 | 2 | 0 | 0 | 351.6 |
| benchmark_gemma4_v0.2.zip | 0.2.0 | gemma4:e2b-it-qat | 6 | 0 | 0 | 3 | 3 | 0 | 405.8 |
| benchmark_gemma4_cpu_vs_vulkan.zip / 20261129T222359Z_h1h4w4fu | 0.2.1 | gemma4:e2b-it-qat | 1 | 0 | 1 | 0 | 0 | 0 | 126.2 |
| benchmark_gemma4_cpu_vs_vulkan.zip / 20261129T222844Z_anwk_ufc | 0.2.1 | gemma4:e2b-it-qat | 1 | 0 | 0 | 1 | 0 | 0 | 179.6 |
| benchmark_gemma4_v0.2.1_vulkan.zip | 0.2.1 | gemma4:e2b-it-qat | 6 | 1 | 1 | 4 | 0 | 0 | 849.1 |
| benchmark_qwen_v0.3.zip | 0.2.1 | qwen3:4b-instruct | 6 | 1 | 4 | 1 | 0 | 0 | 534.5 |
| benchmark_qwen_validation_v1.zip | 0.2.1 | qwen3:4b-instruct | 5 | 0 | 2 | 3 | 0 | 0 | 411.6 |
| benchmark_qwen_validation_v0.4.zip | 0.2.1 | qwen3:4b-instruct | 5 | 5 | 0 | 0 | 0 | 0 | 328.8 |
| benchmark_qwen_specialized_v0.5.zip | 0.3.0 | qwen3:4b-instruct | 6 | 3 | 0 | 3 | 0 | 0 | 494.2 |
| benchmark_recon_v0.4.0.zip | 0.4.0 | qwen3:4b-instruct | 1 | 0 | 0 | 1 | 0 | 0 | 155.1 |
| benchmark_recon_v0.4.1.zip | 0.4.1 | qwen3:4b-instruct | 1 | 0 | 0 | 1 | 0 | 0 | 221.9 |
| benchmark_recon_v0.4.2.zip | 0.4.2 | qwen3:4b-instruct | 1 | 0 | 0 | 1 | 0 | 0 | 120.9 |
| benchmark_full_v0.4.2.zip | 0.4.2 | qwen3:4b-instruct | 5 | 0 | 0 | 5 | 0 | 0 | 309.2 |
| benchmark_full_v0.4.3.zip | 0.4.3 | qwen3:4b-instruct | 5 | 0 | 1 | 4 | 0 | 0 | 305.8 |
| benchmark_full_v0.4.4.zip | 0.4.4 | qwen3:4b-instruct | 5 | 5 | 0 | 0 | 0 | 0 | 74.7 |
| 20261203T204457Z_ykciwgfm | 0.4.5 | qwen3:4b-instruct | 5 | 5 | 0 | 0 | 0 | 0 | 90.6 |
| 20261203T205112Z_2g57hrvx | 0.4.5 | qwen3:4b-instruct | 5 | 4 | 0 | 0 | 0 | 1 | 39.1 |
| 20261203T205339Z_pcgjoc7a | 0.4.5 | qwen3:4b-instruct | 5 | 4 | 0 | 0 | 0 | 1 | 64.2 |
| 20261203T205519Z_xphifof2 | 0.4.5 | qwen3:4b-instruct | 5 | 5 | 0 | 0 | 0 | 0 | 68.9 |

## Reproduction status

The current benchmark harness and both input datasets are available. The historical experiment summary does not include every earlier executable harness; exact reproduction of all older runs has not been established. Automated harness tests use mocked responses; they are separate from recorded local inference experiments.
