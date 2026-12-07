# Architecture and data boundaries

The entire pipeline executes locally. Kali generates controlled traffic in an isolated VirtualBox network; Ubuntu is the monitored endpoint and sensor; the Windows 11 Home host runs the investigation worker, local Ollama model and static dashboard.

```mermaid
flowchart TD
    K[Kali - authorized lab traffic] --> C
    K --> L
    subgraph U[Ubuntu - endpoint and sensor]
        C[Dumpcap - closed PCAPNG files] --> W[Window Manager]
        L[SSH log collector - committed chunks] --> E[Evidence Manager]
        W --> E
        E --> S[Detection Scheduler]
        S --> T[TShark extraction and Python rules]
        T --> O[Deduplication and SQLite outbox]
        O --> P[Outbox Publisher]
    end
    P --> X[VirtualBox exchange - hash-named JSON]
    subgraph H[Windows 11 Home - investigation]
        X --> B[Batch identity and correlation]
        B --> F[Case facts and input checks]
        F --> A[Ollama - local Qwen3]
        A --> V[Output validation and case archive]
        V --> D[Static HTML dashboard]
    end
    D --> R[Human analyst review]
```

## 1. Acquisition and evidence windows

Ubuntu collects closed capture files and complete SSH log lines with a cursor. Window Manager selects whole sealed groups covering the lookback interval; Evidence Manager validates and copies evidence and merges captures. Detection Scheduler invokes deterministic TShark extraction and Python rules.

![Recorded acquisition manifest summary](images/network-acquisition.png)

*Read-only summary extracted from a saved live-session manifest: six closed capture files, three groups, two analyzed while the collector was running. Group windows overlap: packet and alert counts are not additive. This is a retrospective view, not a running collector.*

## 2. Deterministic detection

Python applies five configurable rule predicates to normalized packet observations and SSH authentication records. Findings retain measured counts, timestamps and evidence references. ATT&CK mappings are candidate techniques, not confirmed attacks. See the [rule contract](../detection/docs/DETECTION_RULES.md).

![Offline Detection Engine summary](images/detection-engine.png)

*Excerpt of the saved offline replay: 4,715 packet records, six alerts across five detection categories. English translation of the original Italian CLI output; values are unchanged. The current CLI itself has not been localized.*

## 3. SQLite outbox and local exchange

SQLite outbox persists decisions and queued payloads. `lab-exact-candidate` holds unambiguous exact-duplicate candidates based on primary evidence, not proof of event identity. Default `keep` retains candidates. Publisher writes hash-named JSON to the VirtualBox exchange after completed sessions. Hashes do not authenticate senders.

```text
pipeline_exchange/
└── inbox/
    └── <SHA-256 of payload bytes>.json
```

The queue and original reports remain on Ubuntu; an inbox file is not proof of worker acknowledgement. See the [outbox](../detection/README_ALERT_OUTBOX.md) and [publisher](../detection/README_OUTBOX_PUBLISHER.md) component guides.

## 4. Correlation and local AI triage

The Windows worker deduplicates batch and case identities. Within-snapshot correlation can combine scan and service discovery into possible reconnaissance; cross-batch correlation is excluded. Python derives case facts, validates inputs, retains original evidence and carries deterministic ATT&CK candidate mappings from detection.

Local Ollama runs Qwen3 4B Q4_K_M with prompt 0.6.6, context budget 8192, output budget 256, temperature 0.1 and seed 42. AI receives aggregate facts and validated network identifiers, not raw evidence text, and produces only one recommended investigative action. Format and deterministic checks cannot guarantee correct semantics. All valid recommendations require human review.

![Six archived AI case validation results](images/ai-triage-worker.png)

*Read-only table derived from the six saved live-session case reports. The AI was not invoked again to produce this screenshot.*

A successful case archive includes original input, derived facts, AI request and attempt artifacts, validation results and the final report. See the [handoff guide](../triage/README_PIPELINE.md) for state and failure handling.

## 5. Investigation dashboard

The static dashboard reads ready reports, HTML-escapes dynamic fields and generates a separate local HTML file. No web service, automatic refresh or response action is provided.

![Correlated reconnaissance investigation](images/ai-investigation.png)

The interface separates the deterministic detection summary from the AI recommendation and retains human-review status. Open the [saved demo](../demo/README.md) locally to explore the six exported cases without running the lab.

## 6. Environment diagnostics

`run.py doctor` checks the Detection Engine prerequisites. The broader read-only System Doctor verifies selected local components, permissions, environment and optional artifact integrity.

![System Doctor results with an NTP warning](images/system-doctor.png)

*Ubuntu diagnostic example: 15 PASS, one NTP WARNING, zero FAIL; six saved payloads passed SHA-256 and basic schema checks. No traffic capture, model generation or pipeline changes were performed. The warning remains visible because clock alignment is not guaranteed.*

See [installation](../INSTALLATION.md) and the [System Doctor guide](../tools/README_SYSTEM_DOCTOR.md).

## Scope

Ubuntu is both target and sensor; it observes traffic visible to the selected interface. Time windows overlap, group counts are not additive, and gaps can occur between sessions. SSH timestamps depend on host clocks and log interpretation. HTTP rules cover supported plaintext exchanges, not decrypted HTTPS. No heartbeat, ACK, end-to-end latency metric, automatic cleanup or production coverage claims. All AI recommendations are untrusted until reviewed.
