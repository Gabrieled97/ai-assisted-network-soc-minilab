# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only consistency check for complete SOC Lab triage_input schema 1.0.

Run before evidence sampling. Checks selected aggregate counts against the
original evidence list, not against raw PCAPs or log files. Does not verify
packet eligibility, timestamps, severity, or semantic accuracy of AI reports.
No external dependencies. Never modifies input files or contacts an AI.
"""
import argparse
import json
from pathlib import Path


RULE_KINDS = {
    "port_scan": {"packet"},
    "service_discovery": {"http_exchange"},
    "ssh_failed": {"ssh_log", "packet"},
    "icmp_anomaly": {"packet"},
    "http_suspicious": {"http_exchange"},
}


def check_alert(alert):
    """Return issues requiring review; empty means selected checks passed."""
    issues = []
    rule = alert["rule_id"]
    if rule not in RULE_KINDS:
        return ["Unsupported rule: consistency checks not available"]
    if "evidence_scope" in alert:
        return ["Use the complete original alert, not the AI evidence view"]
    observed = alert["observed"]
    evidence = alert["evidence"]
    if not isinstance(observed, dict) or not isinstance(evidence, list):
        return ["Invalid observed or evidence structure"]

    def compare(field, actual):
        declared = observed.get(field)
        if type(declared) is not int or declared < 0:
            issues.append(f"{field}: missing or invalid declared count")
        elif declared != actual:
            issues.append(f"{field}: declared {declared}, evidence {actual}")

    def compare_values(field, actual):
        declared = observed.get(field)
        if not isinstance(declared, list):
            issues.append(f"{field}: missing or invalid declared list")
        elif set(declared) != actual or len(declared) != len(actual):
            issues.append(f"{field}: declared distinct values differ from evidence")

    def port(record, field):
        value = record[field]
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError(f"Invalid {field}")
        return value

    def text(record, field):
        value = record[field]
        if not isinstance(value, str) or not value:
            raise ValueError(f"Invalid {field}")
        return value

    try:
        ids = [text(e, "evidence_id") for e in evidence]
        if len(set(ids)) != len(ids):
            issues.append("Duplicate evidence IDs")
        if any(not eid.startswith(alert["alert_id"] + ":") for eid in ids):
            issues.append("Evidence ID does not belong to alert")
        if any(e["kind"] not in RULE_KINDS[rule] for e in evidence):
            return issues + ["Unexpected evidence kind for this rule"]

        if rule == "port_scan":
            ports = {port(e, "destination_port") for e in evidence}
            compare("syn_count", len(evidence))
            compare("unique_ports", len(ports))
            compare_values("destination_ports", ports)
        elif rule == "icmp_anomaly":
            # Current engine exports one packet record per counted request.
            compare("echo_request_count", len(evidence))
        elif rule == "ssh_failed":
            logs = [e for e in evidence if e["kind"] == "ssh_log"]
            failed = [e for e in logs if e["status"] == "failed"]
            if len(logs) != len(failed):
                issues.append("Unexpected non-failed log in failed-authentication evidence")
            users = {text(e, "user") for e in failed}
            ports = {port(e, "source_port") for e in failed}
            compare("failed_authentications", len(failed))
            compare("distinct_users", len(users))
            compare_values("users", users)
            compare_values("source_ports", ports)
            compare("connection_context_frames", sum(e["kind"] == "packet" for e in evidence))
        else:
            for e in evidence:
                status = e["status"]
                if type(status) is not int or not 100 <= status <= 599:
                    raise ValueError("Invalid HTTP status code")
                text(e, "uri")
            compare("completed_exchanges", len(evidence))
            if rule == "service_discovery":
                paths = {e["uri"] for e in evidence}
                errors = [e for e in evidence if 400 <= e["status"] <= 599]
                compare("unique_paths", len(paths))
                compare_values("paths", paths)
                compare("error_responses", len(errors))
                compare("error_paths", len({e["uri"] for e in errors}))
            else:
                not_found = [e for e in evidence if e["status"] == 404]
                paths = {e["uri"] for e in not_found}
                compare("responses_404", len(not_found))
                compare("unique_404_paths", len(paths))
                compare_values("paths_404", paths)
    except (KeyError, TypeError, ValueError) as exc:
        issues.append(f"Malformed evidence or aggregate: {exc}")
    return issues


def strict_json(raw):
    def unique_keys(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError(f"Duplicate JSON key: {k}")
            result[k] = v
        return result
    def reject_constant(value):
        raise ValueError(f"Invalid JSON constant: {value}")
    return json.loads(raw, object_pairs_hook=unique_keys, parse_constant=reject_constant)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Complete triage input JSON")
    args = parser.parse_args()
    try:
        data = strict_json(args.input.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("schema_version") != "1.0":
            raise ValueError("Expected triage_input schema 1.0")
        alerts = data["alerts"]
        if not isinstance(alerts, list) or not alerts:
            raise ValueError("Expected a non-empty alert list")
        names = [a["alert_name"] for a in alerts]
        if len(set(names)) != len(names):
            raise ValueError("Duplicate alert names")
        failures = 0
        for alert in alerts:
            issues = check_alert(alert)
            print(f"{alert['alert_name']}: {'REVIEW REQUIRED' if issues else 'OK'}")
            for issue in issues:
                print(f"  - {issue}")
            failures += bool(issues)
        print(f"Result: {len(alerts) - failures}/{len(alerts)} passed selected consistency checks; {failures} require review.")
        return 1 if failures else 0
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
