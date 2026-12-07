> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Supplied lab dataset

The current `config/lab.json` sets `timezone_confirmed: true`, reflecting the tested UTC lab configuration. The profile flag does not independently prove historical synchronization. See [validation](../../docs/VALIDATION.md).

The input archive contains ten previously recorded PCAPNG files, one SSH authentication log, historical TShark CSVs and the earlier detector tests. The release preserves the supplied raw bytes and the historical CSV bytes. Their SHA-256 identities are recorded in `docs/evidence/input_manifest.json`.

## Capture inventory

| Capture | Frames | Role and observed content |
|---|---:|---|
| `tcp_portscan_closed_ports.pcapng` | 2,000 | 1,000 initial SYN packets toward 1,000 ports, with responses |
| `tcp_portscan_open_port_8000.pcapng` | 3 | Single initial SYN toward port 8000 |
| `tcp_connect_scan_port_8000.pcapng` | 4 | Short single-port connection scenario |
| `service_discovery_nmap_sv.pcapng` | 2,091 | Initial multi-port scan followed by eight complete HTTP exchanges |
| `ssh_auth_success_failed.pcapng` | 211 | SSH connection context for successful/failed authentication scenario |
| `ssh_failed_auth_51464.pcapng` | 29 | Overlapping filtered SSH view for client port 51464 |
| `icmp_normal_traffic.pcapng` | 60 | 30 Echo Requests and 30 Echo Replies |
| `icmp_anomalous_traffic.pcapng` | 200 | 100 Echo Requests and 100 Echo Replies |
| `http_normal_traffic.pcapng` | 64 | Six complete GET `/` exchanges, all with status 200 |
| `http_suspicious_traffic.pcapng` | 53 | Five distinct targets, all returning 404 |

Total: **4,715 frame records across files**. This is not a unique-packet count across the entire experiment: the SSH subset overlaps the larger capture. Detectors retain capture boundaries, and authentication failures are counted from the server log rather than packet totals.

The frame counts and reference results in this release were obtained by the restricted test fixture reader and cross-checked where original TShark CSVs were supplied. Production extraction is still performed with TShark. The test reader is not a general PCAP analysis dependency.

## Host and service context

The recorded traffic uses lab source `192.168.1.10` and target `192.168.1.20`. HTTP service traffic uses TCP port 8000. SSH authentication records name `UbuntuSocLab` and test account `soclab`; the configured destination IP provides the server-IP mapping not explicitly present in each log line.

The PCAPs may retain lab host information, HTTP headers and responses. They are presented as controlled evidence with these concrete identifiers, not as a fully anonymized public benchmark. Packet payloads are retained to make investigation reproducible.

## SSH log and time assumptions

`ssh_authentication_logs.txt` contains three records: one accepted password at November 19 22:09:08, then failures at 22:12:12 and 22:12:18. Client port 51464 is shared by the two failure records.

The source format omits year and timezone. The profile supplies `2026`, `UTC`, and `timezone_confirmed: true`. These configuration values align the failure times with the recorded connection interval but do not independently establish historical clock synchronization. The source log has one-second precision, unlike nanosecond-resolution capture timestamps.

The two failure records remain two records even when both the full and subset captures supply compatible connection evidence. Stream numbers and frame numbers can change when a filtered capture is exported; identity always includes the original capture hash.

## Historical CSVs

The supplied CSVs use two earlier schemas: a TCP-focused field selection and an HTTP request/response selection. They remain useful for the original seven port-scan tests and for checking the test fixture reader against real TShark output.

The complete pipeline creates a new canonical schema in `data/processed/generated/`. It includes IPv4/IPv6 addresses, TCP flags/ports/streams, ICMP fields, HTTP metadata and original frame timestamps. It does not overwrite the historical CSVs.

## Separating fixture observations from production claims

The suspicious HTTP sample spans approximately 164.79 seconds from its first request to its last completed response. The 180-second window is an explicit experimental choice to cover this sample. The Nmap HTTP probing fits into the much shorter service-discovery window.

The highest observed one-second ICMP request count is 2 for the normal capture and 10 for the anomalous capture. Normal packet timing has small variations, so a label such as “roughly one request per second” is not a guarantee that every sliding window contains exactly one request.

Thresholds were developed with this small dataset in view. Baseline and positive checks show behavior on these files; they are not a held-out evaluation and cannot establish deployment accuracy. Additional traffic diversity is a future evaluation task, not a reason to recreate the five already completed scenarios now.
