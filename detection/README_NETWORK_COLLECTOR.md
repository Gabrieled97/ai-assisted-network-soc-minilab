> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Network Collector v0.1.0 — bounded integration test

First stage of the Automatic Capture Engine for the isolated AI-Assisted Network SOC MiniLab. Requires Linux, Python 3.10+ and Dumpcap with capture permissions for the current user. No Python packages required. Run from `detection/`.

```sh
python3 -m unittest -v test_network_collector
python3 network_collector.py
```

Defaults: enp0s3, 30-second rotations, approximately 10 MB per file, stop after three files. The size is a rotation threshold, not an absolute storage quota. The collector launches one Dumpcap process and registers files reported closed via `-b printname:stdout` (see https://www.wireshark.org/docs/man-pages/dumpcap.html). Each session uses a unique directory under `live/captures`, with original PCAPNG files and an atomically replaced `capture_manifest.json`. The manifest includes filenames, SHA-256 digests, byte sizes, registration timestamps and session status. Empty captures are retained. Unannounced captures are retained but are not registered as closed evidence. Ctrl+C requests an orderly stop; an interrupted session is not marked complete. A preflight disk-space check is not a continuous storage quota. No automatic deletion or overwrite of prior sessions.

Tests use simulated Dumpcap subprocesses and file fixtures; they do not prove packet capture, format integrity, zero packet loss or live behavior. Validate on Ubuntu with real Dumpcap. This module does not itself collect SSH logs, merge windows, perform detection, deduplicate alerts, publish reports or provide continuous unattended operation. Do not start it as a production service.
