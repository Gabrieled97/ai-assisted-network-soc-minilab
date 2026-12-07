# Licensing and third-party notices

## Project-owned material

AI-Assisted Network SOC MiniLab

Copyright (c) 2026 Gabriele Di Lallo.

The project-owned source code (including tests), original documentation and prompts are licensed under [GNU Affero General Public License v3.0 only (AGPL-3.0-only)](LICENSE), except for the separately identified material below. The project was developed with AI assistance. This notice applies only to rights held by the project owner.

Original laboratory datasets and their data derivatives are licensed under [CC BY-SA 4.0](licenses/CC-BY-SA-4.0.txt), within the scope defined in the [dataset catalog](datasets/README.md). Neither project license supersedes third-party rights.

## MITRE ATT&CK

The project uses selected ATT&CK technique and tactic identifiers, names and references for candidate behavior mappings. The following copyright designation and the complete license in [licenses/MITRE-ATTACK.txt](licenses/MITRE-ATTACK.txt) apply to the reproduced MITRE material:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

ATT&CK is a registered trademark of The MITRE Corporation. The project is independent and is not endorsed by MITRE. Candidate mappings do not establish confirmed attacks or complete defensive coverage.

Official terms: <https://attack.mitre.org/resources/terms-of-use/>. License source: <https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt>.

## External software and models

The following are external dependencies or tools used in the documented laboratory. These notices identify their upstream licensing information, not a grant of rights to redistribute them. The repository does not bundle their executables, operating system images or model weights. Consult the license and notices supplied with the exact installed version.

| Component | Role | Upstream license information |
|---|---|---|
| Python / standard library | Runtime | [Python Software Foundation and included component licenses](https://docs.python.org/3/license.html) |
| Wireshark CLI tools (TShark, Dumpcap, Mergecap) | Packet extraction and capture | [GPL v2 or later; component notices](https://www.wireshark.org/docs/wsdg_html_chunked/ChSrcContribute.html) |
| SQLite | Outbox persistence via Python sqlite3 | [Public-domain dedication for deliverable SQLite code](https://www.sqlite.org/copyright.html) |
| Ollama | Local inference runtime | [MIT License](https://github.com/ollama/ollama/blob/main/LICENSE) |
| Qwen3-4B-Instruct-2507 | Local AI model | [Apache 2.0 upstream model card](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507); also consult the license of the exact Ollama model artifact |
| Nmap | Controlled scenario traffic generation; external tool, not integrated into the product | [Nmap Public Source License](https://nmap.org/npsl/); exact version terms apply |
| VirtualBox | Virtual lab environment | [Oracle VirtualBox licensing information](https://www.virtualbox.org/wiki/Licensing_FAQ); separately installed components may have different terms |
| Ubuntu and Kali Linux | Guest environments | Individual package licenses; see the installed packages' copyright and license notices |

Other system utilities used in the installation and scenario examples remain subject to their own terms. GitHub Actions dependencies are obtained from their respective upstream repositories at workflow execution time.

## Captured third-party content

Network captures can contain protocol payloads, software banners, tool-generated strings and other metadata. The CC BY-SA license covers only rights held by the project owner in the original dataset and its data derivatives. It does not relicense third-party content, establish permission to redistribute that content, or waive privacy or trademark rights. See the [dataset catalog](datasets/README.md) for provenance and license scope.
