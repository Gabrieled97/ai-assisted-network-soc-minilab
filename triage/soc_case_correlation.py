# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Conservative, offline correlation of existing detections, without editing them."""
from collections import defaultdict
from decimal import Decimal
from hashlib import sha256
import json
import re

SEVERITIES = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DEFAULT_WINDOW = Decimal("30")
TITLES = {"port_scan": "TCP Port Scanning", "service_discovery": "Service Discovery",
          "ssh_failed": "SSH Failed Login", "icmp_anomaly": "Anomalous ICMP Traffic",
          "http_suspicious": "Suspicious HTTP Requests"}


def times(alert):
    start = Decimal(str(alert["time"]["first_epoch"]))
    end = Decimal(str(alert["time"]["alert_epoch"]))
    if not start.is_finite() or not end.is_finite() or start > end:
        raise ValueError(f"Invalid detection times: {alert['alert_name']}")
    return start, end


def capture_hash(alert):
    # Require consistent provenance for every record, not a filename hint.
    hashes = {e.get("capture_sha256") for e in alert["evidence"]}
    if len(hashes) != 1:
        return None
    value = next(iter(hashes))
    return value.lower() if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value) else None


def make_case(members, gap=None, shared_capture=None):
    members = sorted(members, key=lambda a: (times(a)[0], a["alert_id"]))
    ids = [a["alert_id"] for a in members]
    key = sha256(json.dumps(sorted(ids), separators=(",", ":")).encode()).hexdigest()
    paired = len(members) == 2
    return {
        "case_id": "case-" + key,
        "case_name": "RECON-" + key[:12] if paired else members[0]["alert_name"],
        "case_type": "possible_network_reconnaissance" if paired else members[0]["rule_id"],
        "title": "Possible Network Reconnaissance" if paired else TITLES[members[0]["rule_id"]],
        "source_ip": members[0]["source_ip"],
        "destination_ip": members[0]["destination_ip"],
        "detection_severity": max((a["severity"] for a in members), key=SEVERITIES.__getitem__),
        "detection_names": [a["alert_name"] for a in members],
        "detection_ids": ids,
        "correlation": {"kind": "possible_reconnaissance" if paired else "single_detection",
                        "gap_seconds": format(gap, "f") if paired else None,
                        "shared_capture_sha256": shared_capture},
        "detections": members,
    }


def correlate(alerts, issues_by_id, max_gap=DEFAULT_WINDOW):
    """Only pair a unique scan->service match with matching endpoints/provenance.

    This is a conservative batch heuristic, not attribution. Multiple plausible
    matches stay separate. Cross-capture/live correlation is not implemented.
    """
    max_gap = Decimal(str(max_gap))
    if not max_gap.is_finite() or max_gap < 0:
        raise ValueError("Correlation window must be finite and nonnegative")
    ids = [a["alert_id"] for a in alerts]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate detection IDs")
    for a in alerts:
        times(a)
        if a["severity"] not in SEVERITIES:
            raise ValueError("Unsupported original detection severity")
    scans, services = defaultdict(list), defaultdict(list)
    for a in alerts:
        if a["alert_id"] not in issues_by_id:
            raise ValueError("Missing input consistency result")
        if issues_by_id[a["alert_id"]] or a["time"].get("basis") != "capture_epoch":
            continue
        if any(e.get("source") != a["source_ip"] or e.get("destination") != a["destination_ip"] for e in a["evidence"]):
            continue
        cap = capture_hash(a)
        if cap is None:
            continue
        key = (a["source_ip"], a["destination_ip"], cap)
        if a["rule_id"] == "port_scan":
            scans[key].append(a)
        elif a["rule_id"] == "service_discovery":
            services[key].append(a)
    forward, reverse = defaultdict(list), defaultdict(list)
    for key in scans.keys() & services.keys():
        for scan in scans[key]:
            for service in services[key]:
                gap = times(service)[0] - times(scan)[1]
                if 0 <= gap <= max_gap:
                    forward[scan["alert_id"]].append((service, gap, key[2]))
                    reverse[service["alert_id"]].append(scan["alert_id"])
    cases, used = [], set()
    for a in alerts:
        matches = forward.get(a["alert_id"], [])
        if len(matches) == 1:
            service, gap, cap = matches[0]
            if len(reverse[service["alert_id"]]) == 1:
                cases.append(make_case([a, service], gap, cap))
                used.update((a["alert_id"], service["alert_id"]))
    cases.extend(make_case([a]) for a in alerts if a["alert_id"] not in used)
    return sorted(cases, key=lambda c: (times(c["detections"][0])[0], c["case_id"]))
