# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Pair observable plaintext HTTP exchanges before evaluating HTTP rules.

A response is evidence only when its frame link, capture, TCP stream and
reversed address/port tuple agree with the request. Missing or contradictory
data is reported through diagnostics, never silently interpreted as benign.
"""
from collections import defaultdict


def _identity(packet):
    return packet.capture_sha256, packet.frame


def _has_connection_metadata(packet):
    return (bool(packet.src) and bool(packet.dst)
            and packet.src_port is not None and packet.dst_port is not None
            and packet.tcp_stream is not None)


def _same_exchange(request, response):
    return (request.tcp_stream == response.tcp_stream
            and request.src == response.dst and request.dst == response.src
            and request.src_port == response.dst_port
            and request.dst_port == response.src_port)


def build_http_exchanges(packets):
    """Return complete exchanges and explicit coverage diagnostics.

    The scalar CSV contract supports one HTTP message per frame. Conflicting
    copies of a frame and frames containing both request and response metadata
    are ambiguous and are excluded. 1xx responses are counted but not analyzed.
    """
    diagnostics = dict.fromkeys([
        "requests", "responses", "complete_exchanges",
        "informational_responses", "unmatched_responses",
        "incomplete_requests", "mismatched_responses", "duplicate_responses",
        "ambiguous_http_frames", "duplicate_packet_rows",
        "missing_http_metadata", "invalid_timing",
    ], 0)
    by_frame = {}
    ambiguous = set()
    for packet in packets:
        if not packet.http_method and packet.http_status is None:
            continue
        key = _identity(packet)
        if key in by_frame:
            if by_frame[key] == packet:
                diagnostics["duplicate_packet_rows"] += 1
            else:
                ambiguous.add(key)
        else:
            by_frame[key] = packet
        if packet.http_method and packet.http_status is not None:
            ambiguous.add(key)
    diagnostics["ambiguous_http_frames"] = len(ambiguous)

    requests = {}
    responses = []
    for key, packet in by_frame.items():
        if key in ambiguous:
            continue
        if packet.http_method:
            diagnostics["requests"] += 1
            if not packet.http_uri or not _has_connection_metadata(packet):
                diagnostics["missing_http_metadata"] += 1
                continue
            requests[key] = packet
        if packet.http_status is not None:
            diagnostics["responses"] += 1
            if 100 <= packet.http_status < 200:
                diagnostics["informational_responses"] += 1
                continue
            if (not 200 <= packet.http_status <= 599
                    or not _has_connection_metadata(packet)):
                diagnostics["missing_http_metadata"] += 1
                continue
            responses.append(packet)

    exchanges = []
    paired_requests = set()
    responses.sort(key=lambda p: (p.capture_sha256, p.timestamp, p.frame))
    for response in responses:
        request_key = (response.capture_sha256, response.request_in)
        request = requests.get(request_key)
        if request is None:
            diagnostics["unmatched_responses"] += 1
            continue
        if not _same_exchange(request, response):
            diagnostics["mismatched_responses"] += 1
            continue
        if request_key in paired_requests:
            diagnostics["duplicate_responses"] += 1
            continue
        if request.response_in is not None and request.response_in != response.frame:
            diagnostics["mismatched_responses"] += 1
            continue
        if response.timestamp < request.timestamp:
            diagnostics["invalid_timing"] += 1
            continue

        paired_requests.add(request_key)
        exchanges.append({
            "capture": request.capture,
            "capture_sha256": request.capture_sha256,
            "request_frame": request.frame,
            "response_frame": response.frame,
            "request_time": request.timestamp,
            "response_time": response.timestamp,
            "source": request.src,
            "destination": request.dst,
            "source_port": request.src_port,
            "destination_port": request.dst_port,
            "tcp_stream": request.tcp_stream,
            "method": request.http_method,
            "uri": request.http_uri,
            "status": response.http_status,
            "user_agent": request.user_agent,
        })

    diagnostics["complete_exchanges"] = len(exchanges)
    diagnostics["incomplete_requests"] = diagnostics["requests"] - len(paired_requests)
    warnings = []
    for name in ["incomplete_requests", "unmatched_responses",
                 "mismatched_responses", "ambiguous_http_frames",
                 "missing_http_metadata", "invalid_timing"]:
        if diagnostics[name]:
            warnings.append(f"HTTP {name}: {diagnostics[name]}; copertura parziale")
    if diagnostics["informational_responses"]:
        warnings.append("Le risposte HTTP 1xx sono escluse dalle regole")
    if diagnostics["duplicate_responses"] or diagnostics["duplicate_packet_rows"]:
        warnings.append("Copie duplicate escluse dal conteggio degli scambi HTTP")
    diagnostics["warnings"] = warnings
    return exchanges, diagnostics


def exchange_evidence(event):
    """JSON-safe evidence for the exact request/response pair."""
    return {
        "kind": "http_exchange", "capture": event["capture"],
        "capture_sha256": event["capture_sha256"],
        "request_frame": event["request_frame"],
        "response_frame": event["response_frame"],
        "request_timestamp_epoch": str(event["request_time"]),
        "response_timestamp_epoch": str(event["response_time"]),
        "source": event["source"], "destination": event["destination"],
        "source_port": event["source_port"],
        "destination_port": event["destination_port"],
        "tcp_stream": event["tcp_stream"], "method": event["method"],
        "uri": event["uri"], "status": event["status"],
        "user_agent": event["user_agent"],
    }


def group_exchanges(exchanges):
    groups = defaultdict(list)
    for event in exchanges:
        key = (event["capture_sha256"], event["source"],
               event["destination"], event["destination_port"])
        groups[key].append(event)
    for key in sorted(groups):
        yield key, sorted(groups[key], key=lambda e: (
            e["response_time"], e["response_frame"], e["request_frame"]))


def exchange_windows(events, window):
    """Yield eligible exchanges at each final response: (t-W, t].

    Both request and response must fit inside the window. A response slower
    than the configured window does not qualify, even if its status is 404.
    """
    active = []
    previous_response = None
    for event in events:
        now = event["response_time"]
        idle_reset = (previous_response is not None
                      and now - previous_response >= window)
        start = now - window
        active = [item for item in active if item["request_time"] > start]
        if event["request_time"] <= start:
            # A slow response may expire old data, but cannot itself trigger
            # or latch an alert. The next eligible exchange evaluates the rule.
            continue
        active.append(event)
        yield event, active, idle_reset
        previous_response = now


HTTP_LIMITATIONS = [
    "Only complete, consistently linked plaintext HTTP/1 exchanges are analyzed.",
    "Both request and response must be inside the configured window; slow or missing responses can evade detection.",
    "Request targets are counted verbatim, including query strings; legitimate applications may trigger these experimental thresholds.",
    "An alert indicates a behavior to investigate, not proof of malicious intent or tool identity.",
]
