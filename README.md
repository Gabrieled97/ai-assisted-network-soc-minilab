# AI-Assisted Network SOC MiniLab

[![Version](https://img.shields.io/badge/version-1.0.0-blue)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)](INSTALLATION.md)
[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Offline tests](https://img.shields.io/badge/offline%20tests-300%20passed-brightgreen)](docs/VALIDATION.md)
[![Offline Python tests](https://github.com/Gabrieled97/ai-assisted-network-soc-minilab/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Gabrieled97/ai-assisted-network-soc-minilab/actions/workflows/tests.yml)
[![Local AI](https://img.shields.io/badge/local%20AI-Qwen3%204B-7357b5)](benchmarks/BENCHMARK_REPORT.md)

[![Deployment](https://img.shields.io/badge/deployment-100%25%20local-brightgreen)](docs/ARCHITECTURE.md)
[![Cloud AI](https://img.shields.io/badge/cloud%20AI-not%20required-blue)](INSTALLATION.md)
[![LinkedIn](https://img.shields.io/badge/ADD%20ME%20ON%20LINKEDIN-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/gabriele-di-lallo/)

**An open-source, fully local network detection and AI-assisted SOC investigation laboratory.**

The entire monitoring and investigation pipeline runs locally, from packet acquisition and SSH authentication log analysis to deterministic detection, alert correlation, AI-assisted investigation and dashboard visualization. No cloud AI services, external inference APIs or paid subscriptions are required to operate the pipeline after setup. Initial software and model downloads require access to their distribution sources.

Python performs deterministic detection and derives the facts; a locally hosted language model recommends one read-only investigative action per case. A human analyst remains responsible for reviewing the results. No response is executed automatically.

[Installation](INSTALLATION.md) · [Quickstart](QUICKSTART.md) · [Architecture](docs/ARCHITECTURE.md) · [Validation](docs/VALIDATION.md) · [AI benchmark](benchmarks/BENCHMARK_REPORT.md)

## Detection capabilities

The Detection Engine identifies five categories of potentially malicious or anomalous activity through network traffic analysis and SSH authentication log inspection. Each rule uses configurable thresholds and traceable evidence, with MITRE ATT&CK candidate mappings where applicable.

| Detection | Demonstration threshold | ATT&CK candidate |
|---|---|---|
| TCP Port Scanning | 50 distinct ports / 1 s | T1046 |
| Service Discovery | 4 distinct HTTP paths, 3 error paths / 1 s | T1046 |
| SSH Brute-Force Indicators | 2 failures / 60 s | T1110.001 |
| ICMP Anomaly | 6 Echo Requests / 1 s | Not mapped |
| Suspicious HTTP Activity | 5 distinct 404 paths, ratio >= 0.8 / 180 s | T1595.003 |

Thresholds are experimental, and technique mappings are investigative hypotheses, not confirmed attacks.

## Dashboard overview

![Security Operations Dashboard showing MITRE ATT&CK candidate mappings and six investigation cases](docs/images/dashboard-overview.png)

*Historical controlled-lab dashboard, 5 December 2026. Seven detection members, six cases, one correlated case, six automatic AI validations passed, and zero report-loading warnings. All six cases still require analyst review.*

## Key features

- **Deterministic detection:** five behavior-based rules for network traffic and SSH authentication logs, with configurable demonstration thresholds.
- **Automated acquisition:** bounded live packet capture, SSH log collection, evidence windows and TShark extraction.
- **Evidence handling:** SHA-256 integrity checks, exact-duplicate candidate handling, persistent SQLite outbox and hash-named JSON handoff.
- **SOC correlation:** within-batch correlation and MITRE ATT&CK candidate mappings.
- **Local AI triage:** Qwen3 4B through Ollama, constrained to one investigative recommendation per case, with automatic input/output checks and mandatory human review.
- **Investigation interface:** read-only static HTML dashboard and read-only System Doctor diagnostics.
- **Reproducibility:** original controlled-lab dataset, recorded AI experiments and 300 automated offline tests across Linux and Windows.

## Explore the dashboard

### Security cases

![Six security cases with severity, source and destination, ATT&CK mappings and analyst review status](docs/images/security-cases.png)

The case inventory preserves detection context, severity, candidate technique mappings and the distinction between automatic AI validation and human review.

### AI-assisted investigation

![Correlated network reconnaissance case showing Python detection facts and a separate AI investigative recommendation](docs/images/ai-investigation.png)

A possible reconnaissance case combines TCP port scanning and service discovery into one investigation. Python derives the factual summary and correlation; the AI provides a suggested investigative action, not an attack verdict or an automated response.

To explore the actual demo, download or clone the repository and open [`demo/soc_dashboard.html`](demo/soc_dashboard.html) locally in a browser. No Python, virtual machines or Ollama are required for viewing the saved HTML. The screenshots and demo are historical exports, not live monitoring or complete evidence archives.

## Architecture

```mermaid
flowchart TD
    K[Kali - controlled traffic] --> C
    subgraph U[Ubuntu - monitored endpoint and sensor]
        C[Dumpcap and SSH collector] --> E[Evidence windows and TShark]
        E --> D[Deterministic Python detection]
        D --> O[Persistent SQLite outbox]
    end
    O --> S[VirtualBox shared inbox]
    subgraph W[Windows - investigation]
        S --> T[Python correlation and triage]
        T --> A[Local Ollama / Qwen3]
        A --> T
        T --> R[Case archives]
        R --> H[Static HTML dashboard]
    end
    H --> V[Human review]
```

The detection and AI stages are deliberately separate. See [architecture and data boundaries](docs/ARCHITECTURE.md) for the acquisition, deduplication, correlation and AI input constraints.

## Getting started

Choose the level of interaction you need. The laboratory was developed and functionally validated on Microsoft Windows 11 Home with Ubuntu and Kali Linux virtual machines running on VirtualBox.

| Mode | Requirements in the documented setup |
|---|---|
| View the saved dashboard | A browser |
| Offline detection | Ubuntu, Python 3.14, TShark and the included fixtures |
| Offline detection and AI triage | Offline detection requirements, Windows Python, a shared exchange, Ollama and `qwen3:4b-instruct` |
| Complete live lab | Full documented setup, including Dumpcap, Mergecap, SSH log collection and a controlled traffic source (Kali in the tested lab) |

Python components use the standard library; no pip dependencies are required. Follow the [installation guide](INSTALLATION.md) to configure the isolated environment, then the [quickstart](QUICKSTART.md) for offline replay or live acquisition. Never generate test traffic against systems outside your authorized laboratory.

## Environment validation — System Doctor

Check the Detection Engine prerequisites before running the lab. From `detection/` on Ubuntu:

```bash
python3 -B run.py doctor
```

This checks Python, configuration, TShark availability, input capture inventory and declared SSH time settings. Actual capture readability is verified by `run`.

![Detection Engine preflight showing Python, TShark and ten input captures](docs/images/detection-doctor.png)

*English translation of the original Italian CLI output; values are unchanged. The current CLI itself has not been localized.*

For broader environment diagnostics, use `tools/system_doctor.py` on Ubuntu and Windows. It reports `PASS`, `WARNING` or `FAIL` for the selected checks without changing system settings, generating traffic or invoking model inference. See the [System Doctor guide](tools/README_SYSTEM_DOCTOR.md) for commands and supported checks.

## Testing and validation

The automated offline suite contains **300 tests**: 121 detection, 125 acquisition (simulated tools), 24 triage, 16 System Doctor and 14 dashboard. All passed in the development repository's GitHub Actions workflow on hosted Linux and Windows runners using Python 3.14. These CI environments are separate from the Windows 11 Home laboratory host.

Functional validation in the configured lab covered six controlled live scenarios (seven distinct detections, six cases, one correlated case) and an offline replay from freshly checked-out source (4,715 packet records, six alerts, five cases). All resulting AI reports passed the implemented automatic checks and still require human review.

See [validation and limitations](docs/VALIDATION.md). CI does not perform real capture or model inference. A complete installation on newly provisioned machines and a fresh model pull have not been independently validated.

## Local AI and benchmarking

The project includes an iterative AI experimentation and benchmarking process involving three locally executed language models:

- **Qwen3 4B Instruct** (`qwen3:4b-instruct`)
- **Microsoft Phi-4 Mini** (`phi4-mini:3.8b`)
- **Google Gemma 4 E2B IT QAT** (`gemma4:e2b-it-qat`)

Across **21 recorded experimental sessions**, different prompts, output contracts, token budgets and validation mechanisms were evaluated to improve the reliability of AI-assisted SOC investigations.

The final v1.0.0 configuration uses **Qwen3 4B Instruct (Q4_K_M)** via Ollama, following iterative development and validation.

Rather than delegating detection and classification to the AI, the final architecture deliberately separates responsibilities:

- **Python:** deterministic detection, severity, correlation and factual summaries.
- **Local AI:** one recommended read-only investigative action per case.
- **Human analyst:** final review and decision-making.

The worker receives aggregate facts and validated network identifiers, not raw evidence text.

The [AI benchmark report](benchmarks/BENCHMARK_REPORT.md) documents experimental results, model comparisons, failures, architectural evolution and known limitations. Model selection does not establish universal superiority over the other evaluated models.

Automatic checks are not a guarantee of factual correctness, safe advice or malicious activity. Model output may vary.

## Repository map

| Path | Responsibility |
|---|---|
| `detection/` | Offline detection, live acquisition, SQLite outbox, fixtures and tests |
| `triage/` | AI worker, correlation, guardrails, benchmark harness and test data |
| `dashboard/` | Static HTML generator |
| `tools/` | Read-only System Doctor |
| `datasets/` | Dataset catalog and expected validation results |
| `benchmarks/` | Historical experiment summary |
| `demo/` | Six saved case reports and a static HTML demo |
| `docs/` | Architecture, validation and screenshots |
| `licenses/` | Separate dataset and third-party license texts |

Additional references: [dataset catalog](datasets/README.md) · [changelog](CHANGELOG.md).

## Scope and limitations

This is an experimental learning and research laboratory, not an enterprise SIEM, production NDR or production security product. Ubuntu is both the target and sensor; visibility depends on the selected interface. Capture gaps, overlapping windows, limited plaintext HTTP coverage and within-batch-only correlation constrain detection. Hashes do not authenticate senders. No production accuracy or throughput claims are made.

No autonomous response, heartbeat, delivery acknowledgement, end-to-end latency metric, automatic recovery or retention is provided. Keep the environment isolated and review all AI recommendations. See [security and safe use](SECURITY.md).

## Author and licensing

**Gabriele Di Lallo** · [GitHub](https://github.com/Gabrieled97) · [LinkedIn](https://www.linkedin.com/in/gabriele-di-lallo/)

Personal project developed with AI assistance, tested in a controlled laboratory.

Copyright (c) 2026 Gabriele Di Lallo. Project-owned source code, documentation and prompts are licensed under [AGPL-3.0-only](LICENSE), except for separately identified material. Original lab datasets and their data derivatives are licensed under [CC BY-SA 4.0](licenses/CC-BY-SA-4.0.txt) within the scope of the [dataset catalog](datasets/README.md). These grants apply only to rights held by the project owner.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK material retains its [separate license](licenses/MITRE-ATTACK.txt). This project is independent and not endorsed by MITRE.

See [third-party notices](THIRD_PARTY_NOTICES.md) for attribution and upstream license information. No third-party model weights, executables or VM images are bundled.
