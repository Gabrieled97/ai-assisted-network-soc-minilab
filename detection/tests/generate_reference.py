# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate labeled reference outputs with the restricted recorded-fixture reader.

Run from the repository root: python3 -m tests.generate_reference
Production extraction remains: python3 run.py run
"""
from pathlib import Path

from src.configuration import load_config
from src.main import analyze_packets
from src.reporting import save_report
from tests.pcap_fixture_reader import read_fixture_packets


def generate():
    root = Path(__file__).resolve().parents[1]
    raw = root / "data/raw"
    http_captures = {"service_discovery_nmap_sv.pcapng", "http_normal_traffic.pcapng",
                     "http_suspicious_traffic.pcapng"}
    packets = []
    for path in sorted(raw.glob("*.pcapng")):
        packets.extend(read_fixture_packets(path, decode_http=path.name in http_captures))
    report = analyze_packets(
        packets, [raw / "ssh_authentication_logs.txt"], load_config(root / "config/lab.json"),
        ingestion_diagnostics={"producer": "restricted_test_fixture_decoder",
                               "production_tshark_run": "not_performed_in_build_environment"},
    )
    report["input_context"] = {
        "producer": "restricted_test_fixture_decoder", "canonical_tshark_extraction": False,
        "implementation": "tests/pcap_fixture_reader.py",
        "scope": "Restricted reader for supplied lab fixtures; not a general dissector or production fallback.",
        "cross_checks": "Relevant fields compared with original supplied TShark CSVs by recorded-capture tests.",
        "remaining_step": "Run canonical TShark extraction and the full engine on Ubuntu.",
    }
    output = root / "examples/reference"
    save_report(report, output)
    summary_path = output / "summary.txt"
    summary_path.write_text(
        "RIFERIMENTO PYTHON SUI FILE DEL LABORATORIO\n"
        "Prodotto con il lettore limitato usato dai test, non con una nuova estrazione TShark.\n"
        "L'esecuzione completa con TShark deve ancora essere verificata sulla VM Ubuntu.\n\n"
        + summary_path.read_text(encoding="utf-8"), encoding="utf-8",
    )
    print(f"Reference: {len(packets)} packet records, {len(report['alerts'])} alerts.")
    print(f"Saved to: {output}")


if __name__ == "__main__":
    generate()
