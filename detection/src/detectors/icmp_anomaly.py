# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""ICMPv4 Echo Request rate detection in event-time windows (t-W, t].

Echo Replies and other ICMP messages do not enter the count. The rule measures
requests to one destination, not the total ICMP bandwidth or evidence of a DoS.
It rearms after a false predicate or a fully idle gap >= W. Rates describe the
configured window, including the unobserved portion of an incomplete window.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping
from decimal import Decimal

from src.common import InputError, positive_decimal, positive_int
from src.models import Finding, packet_evidence


def detect(packets, settings) -> list[Finding]:
    """Detect a count threshold; window_pps = Echo Request count / W."""
    if not isinstance(settings, Mapping):
        raise InputError("icmp_anomaly: i parametri devono essere un oggetto")
    window = positive_decimal(settings.get("window_seconds", "1"),
                              "icmp_anomaly.window_seconds")
    minimum = positive_int(settings.get("min_requests", 6),
                           "icmp_anomaly.min_requests")
    groups = defaultdict(list)
    for packet in packets:
        if (packet.src and packet.dst
                and packet.icmp_type == 8 and packet.icmp_code == 0):
            groups[(packet.capture_sha256, packet.src, packet.dst)].append(packet)

    findings = []
    for (_, source, destination), events in sorted(groups.items()):
        events.sort(key=lambda packet: (packet.timestamp, packet.frame))
        active = deque()
        above = False
        previous_time = None

        for packet in events:
            if (previous_time is not None
                    and packet.timestamp - previous_time >= window):
                above = False
            while active and packet.timestamp - active[0].timestamp >= window:
                active.popleft()
            active.append(packet)
            count = len(active)
            now_above = count >= minimum

            if now_above and not above:
                findings.append(Finding(
                    rule_id="icmp_anomaly",
                    source=source,
                    destination=destination,
                    first_timestamp=active[0].timestamp,
                    alert_timestamp=packet.timestamp,
                    window_seconds=window,
                    severity="medium",
                    summary="Frequenza elevata di richieste ICMP Echo",
                    observed={
                        "echo_request_count": count,
                        "duration_seconds": packet.timestamp - active[0].timestamp,
                        "window_pps": Decimal(count) / window,
                        "icmp_type": 8,
                        "icmp_code": 0,
                    },
                    thresholds={"min_requests": minimum},
                    evidence=[packet_evidence(item) for item in active],
                    limitations=[
                        "Conta solo ICMPv4 Echo Request (tipo 8, codice 0), "
                        "non le risposte o il traffico ICMP complessivo.",
                        "Un ritmo elevato puo derivare da diagnostica autorizzata; "
                        "questa regola non dimostra un attacco DoS.",
                        "La soglia e sperimentale e va calibrata sul contesto.",
                        "PPS = richieste nella finestra / durata configurata; "
                        "non e una media calcolata sulla sola durata del burst.",
                        "Un intervallo parzialmente catturato non dimostra "
                        "l'assenza di altri pacchetti nel resto della finestra.",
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
