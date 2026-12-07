# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Behavioral HTTP service probing: several targets plus several errors."""
import argparse
from decimal import Decimal
from pathlib import Path
import sys

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.common import InputError, positive_decimal, positive_int, read_csv_rows
from src.http_events import (
    HTTP_LIMITATIONS, build_http_exchanges, exchange_evidence,
    exchange_windows, group_exchanges,
)
from src.models import Finding


def detect(packets, settings):
    window = positive_decimal(settings.get("window_seconds", "1"))
    min_paths = positive_int(settings.get("min_paths", 4), "min_paths")
    min_errors = positive_int(settings.get("min_errors", 3), "min_errors")
    exchanges, _ = build_http_exchanges(packets)
    findings = []
    for key, events in group_exchanges(exchanges):
        above = False
        for event, active, idle_reset in exchange_windows(events, window):
            if idle_reset:
                above = False
            paths = {item["uri"] for item in active}
            error_events = [item for item in active if 400 <= item["status"] <= 599]
            error_paths = {item["uri"] for item in error_events}
            triggered = len(paths) >= min_paths and len(error_paths) >= min_errors
            if triggered and not above:
                first = min(item["request_time"] for item in active)
                findings.append(Finding(
                    rule_id="service_discovery", source=key[1],
                    destination=key[2], destination_port=key[3],
                    first_timestamp=first, alert_timestamp=event["response_time"],
                    window_seconds=window, severity="medium",
                    summary="Possible HTTP service probing: several distinct request targets returned errors.",
                    observed={
                        "completed_exchanges": len(active),
                        "unique_paths": len(paths), "error_paths": len(error_paths),
                        "error_responses": len(error_events), "paths": sorted(paths),
                        "observed_span_seconds": event["response_time"] - first,
                        "requests_per_window_second": len(active) / window,
                    },
                    thresholds={"min_paths": min_paths, "min_errors": min_errors},
                    evidence=[exchange_evidence(item) for item in active],
                    limitations=list(HTTP_LIMITATIONS),
                ))
            above = triggered
    return findings


def detect_service_discovery(path, window_seconds, min_paths, min_errors):
    """Compatibility interface for the previously demonstrated lab script."""
    from src.ingestion import load_packets_csv
    # A CSV extracted only for TCP flags has no HTTP visibility. Reject that
    # schema explicitly instead of presenting missing fields as no findings.
    read_csv_rows(path, [
        "frame.number", "frame.time_epoch", "ip.src", "ip.dst",
        "tcp.srcport", "tcp.dstport", "tcp.stream", "http.request.method",
        "http.request.uri", "http.response.code", "http.user_agent",
        "http.request_in", "http.response_in",
    ])
    packets = load_packets_csv(path)
    exchanges, _ = build_http_exchanges(packets)
    results = {
        (event["source"], event["destination"], str(event["destination_port"])): []
        for event in exchanges
    }
    for finding in detect(packets, {
        "window_seconds": window_seconds, "min_paths": min_paths,
        "min_errors": min_errors,
    }):
        evidence = [{
            "request_time": Decimal(item["request_timestamp_epoch"]),
            "response_time": Decimal(item["response_timestamp_epoch"]),
            "method": item["method"], "uri": item["uri"],
            "status": item["status"], "user_agent": item["user_agent"],
            "request_frame": item["request_frame"],
            "response_frame": item["response_frame"],
        } for item in finding.evidence]
        key = (finding.source, finding.destination, str(finding.destination_port))
        results[key].append({
            "unique_paths": finding.observed["unique_paths"],
            "error_paths": finding.observed["error_paths"],
            "paths": finding.observed["paths"],
            "alert_timestamp": finding.alert_timestamp, "evidence": evidence,
        })
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    parser.add_argument("--window", default="1")
    parser.add_argument("--min-paths", type=int, default=4)
    parser.add_argument("--min-errors", type=int, default=3)
    args = parser.parse_args()
    try:
        results = detect_service_discovery(
            args.csv_file, args.window, args.min_paths, args.min_errors)
    except InputError as error:
        parser.error(str(error))
    for pair, alerts in results.items():
        print("IP sorgente:", pair[0])
        print("IP destinazione:", pair[1])
        print("Porta destinazione:", pair[2])
        for alert in alerts:
            print("ALERT: Possible Service Discovery")
            print("File analizzato:", args.csv_file.name)
            print("Risorse differenti:", alert["unique_paths"])
            print("Risorse con errori:", alert["error_paths"])
            print("Finestra in secondi:", args.window)
            print("Timestamp alert:", alert["alert_timestamp"])
            print("Evidenze:")
            for event in alert["evidence"]:
                print(event["method"], event["uri"], "HTTP", event["status"],
                      "Frame richiesta:", event["request_frame"],
                      "Frame risposta:", event["response_frame"],
                      "User-Agent:", event["user_agent"])
        if not alerts:
            print("Nessun alert")
    if not results:
        print("Nessuno scambio HTTP completo rilevato: verificare la copertura dei dati")
    from src.ingestion import load_packets_csv
    _, diagnostics = build_http_exchanges(load_packets_csv(args.csv_file))
    for warning in diagnostics["warnings"]:
        print("AVVISO:", warning, file=sys.stderr)


if __name__ == "__main__":
    main()
