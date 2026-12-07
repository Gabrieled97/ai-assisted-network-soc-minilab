# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Vertical initial-SYN scan detection over event-time windows (t-W, t].

An alert is emitted when the predicate becomes true after an eligible packet.
It remains suppressed while the predicate is true at successive arrivals.
A false predicate or a fully idle gap >= W rearms the rule. This is threshold
crossing suppression, not full incident deduplication or a live network sensor.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
import sys

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.common import InputError, positive_decimal, positive_int, read_csv_rows
from src.models import Finding, Packet, packet_evidence


def _settings(settings):
    if not isinstance(settings, Mapping):
        raise InputError("port_scan: i parametri devono essere un oggetto")
    return (
        positive_decimal(settings.get("window_seconds", "1"),
                         "port_scan.window_seconds"),
        positive_int(settings.get("min_ports", 50), "port_scan.min_ports"),
    )


def _eligible(packet: Packet) -> bool:
    return bool(
        packet.src and packet.dst and packet.dst_port is not None
        and packet.syn is True and packet.ack is False and packet.rst is False
    )


def detect(packets, settings) -> list[Finding]:
    """Count distinct destination ports per capture/source/destination.

    Input consists of normalized Packet records; ingestion validates fields.
    Settings are validated here as well as at the CLI boundary.
    window_pps is the number of eligible SYN packets divided by configured W;
    it is not a rate extrapolated from the span between the first/last packet.
    """
    window, minimum = _settings(settings)
    groups = defaultdict(list)
    for packet in packets:
        if _eligible(packet):
            groups[(packet.capture_sha256, packet.src, packet.dst)].append(packet)

    findings = []
    for (_, source, destination), events in sorted(groups.items()):
        events.sort(key=lambda packet: (packet.timestamp, packet.frame))
        active = deque()
        ports = Counter()
        above = False
        previous_time = None

        for packet in events:
            if (previous_time is not None
                    and packet.timestamp - previous_time >= window):
                above = False

            while active and packet.timestamp - active[0].timestamp >= window:
                expired = active.popleft()
                ports[expired.dst_port] -= 1
                if ports[expired.dst_port] == 0:
                    del ports[expired.dst_port]

            active.append(packet)
            ports[packet.dst_port] += 1
            now_above = len(ports) >= minimum

            if now_above and not above:
                count = len(active)
                findings.append(Finding(
                    rule_id="port_scan",
                    source=source,
                    destination=destination,
                    first_timestamp=active[0].timestamp,
                    alert_timestamp=packet.timestamp,
                    window_seconds=window,
                    severity="medium",
                    summary="Possibile scansione TCP verso porte differenti",
                    observed={
                        "syn_count": count,
                        "unique_ports": len(ports),
                        "destination_ports": sorted(ports),
                        "duration_seconds": packet.timestamp - active[0].timestamp,
                        "window_pps": Decimal(count) / window,
                    },
                    thresholds={"min_ports": minimum},
                    evidence=[packet_evidence(item) for item in active],
                    limitations=[
                        "Rileva SYN iniziali verso molte porte dello stesso host; "
                        "non copre ogni tecnica di scansione.",
                        "Scansioni lente o distribuite possono restare sotto soglia.",
                        "Una scansione autorizzata puo soddisfare la stessa regola.",
                        "I conteggi descrivono la finestra al raggiungimento della "
                        "soglia, non il totale finale della scansione.",
                        "I SYN ripetuti contano nei PPS, ma una porta conta una "
                        "sola volta finche e presente nella finestra.",
                    ],
                ))

            above = now_above
            previous_time = packet.timestamp

    findings.sort(key=lambda finding: (
        finding.alert_timestamp,
        finding.evidence[0]["capture_sha256"],
        finding.source,
        finding.destination,
        finding.evidence[-1]["frame"],
    ))
    return findings


def detect_port_scan(path, port_threshold, window_seconds):
    """Compatibility adapter for the seven original lab tests and old CLI.

    The structured detector above is shared by this interface and the engine;
    there is no second copy of the detection algorithm.
    """
    settings = {"window_seconds": window_seconds, "min_ports": port_threshold}
    _settings(settings)
    from src.ingestion import load_packets_csv

    path = Path(path)
    # The shared loader also accepts HTTP-only legacy CSVs. This adapter needs
    # the TCP columns: missing flags must not be mistaken for absent SYNs.
    read_csv_rows(path, [
        "frame.number", "frame.time_epoch", "ip.src", "ip.dst",
        "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
        "tcp.flags.reset",
    ])
    packets = load_packets_csv(path)
    pairs = sorted({(packet.src, packet.dst)
                    for packet in packets if _eligible(packet)})
    results = {pair: [] for pair in pairs}
    for finding in detect(packets, settings):
        results[(finding.source, finding.destination)].append({
            "syn_count": finding.observed["syn_count"],
            "unique_ports": finding.observed["unique_ports"],
            "duration": finding.observed["duration_seconds"],
            "first_timestamp": finding.first_timestamp,
            "alert_timestamp": finding.alert_timestamp,
            "frame_numbers": [item["frame"] for item in finding.evidence],
        })
    return results


def main():
    parser = argparse.ArgumentParser(description="Rilevamento di scansioni TCP da CSV")
    parser.add_argument("csv_file", type=Path)
    parser.add_argument("--threshold", type=int, default=50,
                        help="Numero minimo di porte differenti (default: 50)")
    parser.add_argument("--window", default="1",
                        help="Durata della finestra in secondi (default: 1)")
    args = parser.parse_args()
    try:
        window = positive_decimal(args.window)
        results = detect_port_scan(args.csv_file, args.threshold, window)
    except InputError as error:
        parser.error(str(error))

    for pair, alerts in results.items():
        print("IP sorgente:", pair[0])
        print("IP destinazione:", pair[1])
        for alert in alerts:
            print("ALERT: Possibile TCP Port Scanning")
            print("Pacchetti SYN:", alert["syn_count"])
            print("Porte differenti:", alert["unique_ports"])
            print("Soglia:", args.threshold)
            print("Finestra in secondi:", window)
            print("Durata osservata:", alert["duration"])
            print("File analizzato:", args.csv_file.name)
            print("Timestamp iniziale:", alert["first_timestamp"])
            print("Timestamp alert:", alert["alert_timestamp"])
            print("Pacchetti di evidenza:", alert["frame_numbers"])
        if not alerts:
            print("Nessun alert")
    if not results:
        print("Nessun SYN iniziale rilevato")


if __name__ == "__main__":
    main()
