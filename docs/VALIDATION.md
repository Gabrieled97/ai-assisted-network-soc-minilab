# Validation and limitations

The lab was developed and functionally validated on Microsoft Windows 11 Home with Ubuntu 26.04.1 and Kali Linux guests in VirtualBox. The automated test suite also passed on independent hosted Ubuntu and Windows Server 2025 GitHub Actions runners using Python 3.14. The runner operating system is not the personal development host.

| Component | Offline tests passed |
|---|---:|
| Detection | 121/121 |
| Acquisition (simulated tools) | 125/125 |
| Triage and benchmark harness | 24/24 |
| System Doctor | 16/16 |
| Dashboard | 14/14 |
| **Total** | **300/300** |

The recorded workflow ran in the development repository. The public workflow uses the same test configuration. It does not exercise real capture or AI inference. See [Quickstart](../QUICKSTART.md) for reproduction commands.

## Functional validation

| Result | Controlled live sessions | Offline replay |
|---|---:|---:|
| Capture files | 36 | 10 |
| Packet records | 4,322 | 4,715 |
| Distinct detections | 7 | 6 |
| Investigation cases | 6 | 5 |
| Correlated cases | 1 | 1 |
| Automatic AI checks passed | 6 | 5 |
| Cases awaiting human review | 6 | 5 |
| Dashboard read warnings | 0 | 0 |

Six bounded live sessions covered the five individual detection categories and a correlated reconnaissance scenario. Zero capture drops were reported, not guaranteed. Overlapping windows and captures do not establish unique-packet counts across all inputs. The offline replay used freshly checked-out source and fresh triage state in the existing configured laboratory. See [dataset catalog](../datasets/README.md) for fixture provenance.

## Scope

- The full installation on newly provisioned machines and a fresh model pull have not been validated. Follow the [installation guide](../INSTALLATION.md), including model digest verification and conditional TShark permissions.
- System Doctor checks can report an NTP warning on an isolated guest; clock synchronization is not established by a manual comparison.
- Offline fixture tests use a restricted reader, not a general PCAP decoder. No production accuracy, throughput, general false-positive rate or complete visibility has been established.
- Hashes do not authenticate senders. AI checks are not a guarantee of factual accuracy or safe advice. Human review remains mandatory. See the [AI benchmark](../benchmarks/BENCHMARK_REPORT.md).
