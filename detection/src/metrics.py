# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Descriptive packet rates, separate from threshold-crossing alert snapshots."""
from collections import defaultdict, deque

from src.common import positive_decimal


def window_metrics(packets, config):
    """Measure the highest observed trailing-window count for each host pair.

    Counts include repeated packets of the selected kind. They do not estimate
    unobserved traffic before/after a capture or combine overlapping captures.
    """
    groups = defaultdict(list)
    for packet in packets:
        if packet.syn is True and packet.ack is False and packet.rst is False:
            kind = "initial_tcp_syn"
        elif packet.icmp_type == 8 and packet.icmp_code == 0:
            kind = "icmp_echo_request"
        else:
            continue
        groups[(packet.capture, packet.capture_sha256, packet.src, packet.dst, kind)].append(packet)
    result = []
    for (capture, digest, source, destination, kind), items in sorted(groups.items()):
        section = "port_scan" if kind == "initial_tcp_syn" else "icmp_anomaly"
        window = positive_decimal(config[section]["window_seconds"])
        items.sort(key=lambda p: (p.timestamp, p.frame))
        active = deque()
        peak_count = 0
        peak_packet = items[0]
        for packet in items:
            while active and packet.timestamp - active[0].timestamp >= window:
                active.popleft()
            active.append(packet)
            if len(active) > peak_count:
                peak_count = len(active)
                peak_packet = packet
        result.append({
            "capture": capture, "capture_sha256": digest,
            "source_ip": source, "destination_ip": destination, "packet_kind": kind,
            "eligible_packets": len(items), "window_seconds": window,
            "peak_window_count": peak_count, "peak_window_pps": peak_count / window,
            "peak_window_end_epoch": peak_packet.timestamp,
            "peak_window_end_frame": peak_packet.frame,
            "first_epoch": items[0].timestamp, "last_epoch": items[-1].timestamp,
            "observed_span_seconds": items[-1].timestamp - items[0].timestamp,
            "bounds": "(t-W,t]",
            "coverage": "observed packets only; capture-edge windows can have incomplete coverage",
        })
    return result
