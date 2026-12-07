# Dataset catalog

| Material | Repository path |
|---|---|
| Ten original PCAPNGs and SSH text fixture | [`detection/data/raw/`](../detection/data/raw/) |
| Historical CSV test fixtures | [`detection/data/processed/`](../detection/data/processed/) |
| AI lab input | [`triage/triage_input.json`](../triage/triage_input.json) |
| Synthetic AI validation input | [`triage/triage_validation_v1.json`](../triage/triage_validation_v1.json) |

These locations preserve existing test and CLI expectations. [validation_expected_v1.md](validation_expected_v1.md) documents the deliberately inconsistent synthetic input. Original fixture hashes are in [`detection/docs/evidence/input_manifest.json`](../detection/docs/evidence/input_manifest.json).

## Dataset license

Copyright (c) 2026 Gabriele Di Lallo, to the extent that copyright or other applicable licensed rights are held by the project owner.

The original lab captures, SSH log fixture and original dataset-derived data (including historical CSV fixtures and lab evidence reproduced in reference inputs and reports) are made available under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), solely to the extent of the rights held by the project owner. See the [full license](../licenses/CC-BY-SA-4.0.txt).

Suggested attribution: Gabriele Di Lallo, AI-Assisted Network SOC MiniLab — original lab dataset, 2026; CC BY-SA 4.0. Include the repository link, license link and an indication of changes where applicable.

Project source code, original documentation, prompts and synthetic test material authored for the software are covered by [AGPL-3.0-only](../LICENSE), except for separately identified data and third-party material. In mixed reports and HTML exports, the dataset license applies to the licensed data portions, not the software that renders them. MITRE ATT&CK material retains its [separate license](../licenses/MITRE-ATTACK.txt). No third-party rights, privacy rights or trademark rights are granted by the project owner.

## Provenance and safe use

The original captures were generated in the project owner’s personal isolated laboratory; no company or third-party user traffic or externally downloaded datasets were used, according to the owner. The supplied logs, CSVs and reports derive from that laboratory or synthetic test inputs. Captures are not anonymized and retain lab identifiers, timestamps, capture metadata and protocol payloads. This is not exhaustive privacy clearance or proof of rights in embedded third-party material. See [third-party notices](../THIRD_PARTY_NOTICES.md).

The dataset is intended for controlled research, learning and validation of this lab, not as a representative production monitoring dataset. Raw operational archives, unrelated captures and raw benchmark archives are excluded. Preserve the original fixture bytes and hashes when reproducing the recorded results; identify adapted data separately.
