# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Small shared records: packets are facts, findings are rule results."""
from dataclasses import dataclass, field
from decimal import Decimal


@dataclass(frozen=True)
class Packet:
    capture: str
    capture_sha256: str
    frame: int
    timestamp: Decimal
    src: str = ""
    dst: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    tcp_stream: int | None = None
    syn: bool | None = None
    ack: bool | None = None
    rst: bool | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    http_method: str = ""
    http_uri: str = ""
    http_status: int | None = None
    user_agent: str = ""
    request_in: int | None = None
    response_in: int | None = None
    frame_length: int | None = None
    tcp_length: int | None = None


@dataclass
class Finding:
    rule_id: str
    source: str
    destination: str
    first_timestamp: Decimal
    alert_timestamp: Decimal
    window_seconds: Decimal
    severity: str
    summary: str
    observed: dict
    thresholds: dict
    evidence: list[dict]
    destination_port: int | None = None
    limitations: list[str] = field(default_factory=list)
    time_basis: str = "capture_epoch"
    assumptions: dict = field(default_factory=dict)


def packet_evidence(packet: Packet) -> dict:
    """A frame number is meaningful only with its original capture identity."""
    return {
        "kind": "packet", "capture": packet.capture,
        "capture_sha256": packet.capture_sha256, "frame": packet.frame,
        "timestamp_epoch": str(packet.timestamp),
        "source": packet.src, "destination": packet.dst,
        "source_port": packet.src_port, "destination_port": packet.dst_port,
        "tcp_stream": packet.tcp_stream,
    }
