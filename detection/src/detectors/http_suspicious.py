# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Repeated 404s across distinct targets: an enumeration hypothesis."""
from src.common import InputError, decimal_value, positive_decimal, positive_int
from src.http_events import (
    HTTP_LIMITATIONS, build_http_exchanges, exchange_evidence,
    exchange_windows, group_exchanges,
)
from src.models import Finding


def detect(packets, settings):
    window = positive_decimal(settings.get("window_seconds", "180"))
    min_paths = positive_int(settings.get("min_404_paths", 5), "min_404_paths")
    min_ratio = decimal_value(settings.get("min_404_ratio", "0.8"), "min_404_ratio")
    if not 0 < min_ratio <= 1:
        raise InputError("min_404_ratio: deve essere maggiore di zero e al massimo 1")
    exchanges, _ = build_http_exchanges(packets)
    findings = []
    for key, events in group_exchanges(exchanges):
        above = False
        for event, active, idle_reset in exchange_windows(events, window):
            if idle_reset:
                above = False
            not_found = [item for item in active if item["status"] == 404]
            paths = {item["uri"] for item in not_found}
            ratio = decimal_value(len(not_found)) / len(active) if active else decimal_value(0)
            triggered = len(paths) >= min_paths and ratio >= min_ratio
            if triggered and not above:
                first = min(item["request_time"] for item in active)
                findings.append(Finding(
                    rule_id="http_suspicious", source=key[1],
                    destination=key[2], destination_port=key[3],
                    first_timestamp=first, alert_timestamp=event["response_time"],
                    window_seconds=window, severity="medium",
                    summary="Possible HTTP resource enumeration: repeated 404 responses across distinct targets.",
                    observed={
                        "completed_exchanges": len(active),
                        "unique_404_paths": len(paths), "responses_404": len(not_found),
                        "response_404_ratio": ratio, "paths_404": sorted(paths),
                        "observed_span_seconds": event["response_time"] - first,
                    },
                    thresholds={"min_404_paths": min_paths, "min_404_ratio": min_ratio},
                    evidence=[exchange_evidence(item) for item in active],
                    limitations=list(HTTP_LIMITATIONS) + [
                        "The 404 ratio uses only complete matched exchanges; unmatched traffic is not in its denominator.",
                        "The lab thresholds were selected using a small controlled dataset, not a general production baseline.",
                    ],
                ))
            above = triggered
    return findings
