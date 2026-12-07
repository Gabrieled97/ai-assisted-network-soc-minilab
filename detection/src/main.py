# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""One command-line entry point, five deterministic detection rules."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import platform
import sys

from src.common import InputError, decimal_value
from src.configuration import load_config
from src.detectors import port_scan, service_discovery, ssh_failed, icmp_anomaly, http_suspicious
from src.http_events import build_http_exchanges
from src.ingestion import extract_dataset, load_dataset, tshark_version
from src.metrics import window_metrics
from src.reporting import (RULE_NAMES, assign_alert_names, json_value, packet_summary, relate_alerts,
                           save_report, serialize_finding, text_report, verify_evidence)
from src.ssh_logs import event_identity, load_ssh_events

ROOT = Path(__file__).resolve().parents[1]


def analyze_packets(packets, log_paths, config, manifest=None, ingestion_diagnostics=None):
    """Pure orchestration: detectors provide findings, reporting adds traceability."""
    findings = []
    for module, key in [(port_scan, "port_scan"), (service_discovery, "service_discovery"),
                        (icmp_anomaly, "icmp_anomaly"), (http_suspicious, "http_suspicious")]:
        findings.extend(module.detect(packets, config[key]))
    ssh_events, ssh_diagnostics, warnings = [], [], []
    for path in log_paths:
        events, diagnostics = load_ssh_events(path, config["ssh_failed"])
        ssh_events.extend(events)
        ssh_diagnostics.append(diagnostics)
        warnings.extend(diagnostics["warnings"])
    unique_ssh = {event_identity(event): event for event in ssh_events}
    if len(unique_ssh) != len(ssh_events):
        warnings.append("Copie dello stesso evento SSH presenti in più log sono state conteggiate una volta.")
    if not log_paths:
        warnings.append("Nessun log SSH disponibile: la regola SSH non ha dati di autenticazione da valutare.")
    findings.extend(ssh_failed.detect(list(unique_ssh.values()), config["ssh_failed"], packets))
    _, http_diagnostics = build_http_exchanges(packets)
    warnings.extend(http_diagnostics["warnings"])
    if manifest:
        for entry in manifest.get("captures", []):
            if entry.get("tshark_stderr"):
                warnings.append(f"TShark {entry['capture']}: {entry['tshark_stderr']}")
    findings.sort(key=lambda f: (f.alert_timestamp, f.rule_id, f.source, f.destination))
    alerts = [serialize_finding(finding) for finding in findings]
    assign_alert_names(alerts)
    verified = verify_evidence(alerts, packets, log_paths, config["ssh_failed"])
    counts = Counter(alert["rule_id"] for alert in alerts)
    summary = {
        "packet_rows": len(packets), "captures_with_packets": len({p.capture_sha256 for p in packets}),
        "alerts_by_rule": {rule: counts[rule] for rule in RULE_NAMES},
        "ssh_records": len(unique_ssh),
        "ssh_failed_records": sum(e["status"] == "failed" for e in unique_ssh.values()),
        "ssh_accepted_records": sum(e["status"] == "accepted" for e in unique_ssh.values()),
        "captures": packet_summary(packets),
        "window_metrics": window_metrics(packets, config),
    }
    return json_value({
        "schema_version": "1.0", "engine_version": "0.1.2",
        "generated_utc": datetime.now(timezone.utc).isoformat(), "python_version": platform.python_version(),
        "configuration": config, "extraction_manifest": manifest,
        "input_context": {
            "producer": manifest.get("producer") if manifest else "provided_normalized_packet_records",
            "canonical_tshark_extraction": bool(manifest and manifest.get("producer") == "tshark"),
        },
        "summary": summary, "alerts": alerts,
        "related_alerts": relate_alerts(alerts, decimal_value(config["correlation_seconds"])),
        "data_quality": {"ingestion": ingestion_diagnostics or {}, "http": http_diagnostics, "ssh": ssh_diagnostics},
        "evidence_verification": verified, "warnings": list(dict.fromkeys(warnings)),
        "scope": "Experimental lab detection output. No general accuracy claims; AI triage runs in a separate worker.",
    })


def parser_for_cli():
    parser = argparse.ArgumentParser(description="SOC Network Lab: estrazione, cinque detection e alert verificabili")
    parser.add_argument("command", choices=["doctor", "extract", "analyze", "run"],
                        help="doctor controlla l'ambiente; run estrae e analizza")
    parser.add_argument("--raw-dir", type=Path, default=ROOT / "data/raw", help="cartella PCAPNG e log originali")
    parser.add_argument("--processed-dir", type=Path, default=ROOT / "data/processed/generated")
    parser.add_argument("--output", type=Path, default=ROOT / "alerts/latest")
    parser.add_argument("--config", type=Path, default=ROOT / "config/lab.json")
    parser.add_argument("--tshark", default="tshark", help="nome o percorso dell'eseguibile TShark")
    return parser


def main(argv=None):
    args = parser_for_cli().parse_args(argv)
    try:
        config = load_config(args.config)
        if sys.version_info < (3, 10):
            raise InputError("Serve Python 3.10 o successivo")
        if args.command == "doctor":
            print("Python:", platform.python_version())
            print("Configurazione:", args.config)
            print("Dati originali:", args.raw_dir)
            captures = [*args.raw_dir.glob("*.pcapng"), *args.raw_dir.glob("*.pcap")]
            print("Catture trovate:", len(captures))
            print("TShark:", tshark_version(args.tshark))
            print("Fuso dichiarato per SSH:", config["ssh_failed"]["timezone"])
            print("Fuso SSH confermato:", config["ssh_failed"]["timezone_confirmed"])
            print("AI locale: Triage Worker separato; usare System Doctor per la verifica completa.")
            print("Controllo ambiente completato. La lettura delle catture verrà verificata da 'run'.")
            return 0 if captures else 2
        if args.command in {"extract", "run"}:
            print("Estrazione delle catture con TShark...")
            manifest = extract_dataset(args.raw_dir, args.processed_dir, config["extraction"], args.tshark)
            print(f"Estratte {len(manifest['captures'])} catture; manifest salvato.")
            if args.command == "extract":
                return 0
        packets, manifest, diagnostics = load_dataset(args.raw_dir, args.processed_dir)
        log_paths = [args.raw_dir / entry["file"] for entry in manifest["logs"]]
        report = analyze_packets(packets, log_paths, config, manifest, diagnostics)
        save_report(report, args.output)
        print(text_report(report))
        print("Risultati salvati in:", args.output.resolve())
        return 0
    except (InputError, OSError) as error:
        print(f"ERRORE: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
