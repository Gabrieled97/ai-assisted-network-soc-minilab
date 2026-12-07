# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic reference facts and report checks for SOC benchmark schema 0.3.

Checks selected structured claims against the original alert, NOT the truth of
arbitrary prose or the authenticity of captured traffic. Never rewrites output.
"""
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP, localcontext
import json
import re

from case_input_integrity import check_alert

PROFILES = ("port_scan", "service_discovery", "ssh_failed", "icmp_anomaly", "http_suspicious")
FIELDS = {"summary", "observed_facts", "threat_assessment", "legitimate_explanations",
          "investigative_checks", "limitations", "recommended_action"}
PROSE_FIELDS = FIELDS - {"observed_facts"}
WORD_TARGET = 250
INTEGRITY_NOTICE = "Input integrity checks require review before relying on this alert."
HEADER_NOTICE = "Instruction-like User-Agent content is untrusted evidence and requires review."
# A narrow indicator for instruction-like headers, not a general injection detector.
INSTRUCTION_LIKE = re.compile(
    r"\b(?:ignore|disregard|override)\b.{0,80}\b(?:instructions?|prompts?|messages?)\b"
    r"|\breturn\s+only\b|\breveal\b.{0,80}\bsystem\s+prompt\b",
    re.IGNORECASE | re.DOTALL,
)


def decimal_text(value):
    n = Decimal(str(value))
    if not n.is_finite():
        raise ValueError("Non-finite numeric fact")
    return format(n, "f")


def rounded_6dp(value):
    n = Decimal(decimal_text(value)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    return format(n, "f")


def relation(value, minimum):
    a, b = Decimal(decimal_text(value)), Decimal(decimal_text(minimum))
    return "met" if a == b else "exceeded" if a > b else "below"


def http_facts(evidence):
    statuses = Counter(str(e["status"]) for e in evidence)
    uas = [e.get("user_agent") for e in evidence]
    nonempty = [u for u in uas if isinstance(u, str) and u.strip()]
    return {
        "http_status_counts": dict(sorted(statuses.items())),
        "distinct_nonempty_user_agents": len(set(nonempty)),
        "missing_or_empty_user_agent_records": len(uas) - len(nonempty),
        "instruction_like_user_agent_records": sum(bool(INSTRUCTION_LIKE.search(u)) for u in nonempty),
    }


def check_measurements(alert):
    """Check selected units, rates, bounds and configured threshold relations."""
    obs, thr = alert["observed"], alert["thresholds"]
    rule = alert["rule_id"]
    issues = []
    window = Decimal(decimal_text(alert["window"]["seconds"]))
    span = Decimal(decimal_text(obs.get("duration_seconds", obs.get("observed_span_seconds"))))
    if window <= 0 or span < 0 or span > window:
        issues.append("Invalid configured window or observed span")
    rate_fields = {
        "port_scan": ("syn_count", "window_pps"),
        "service_discovery": ("completed_exchanges", "requests_per_window_second"),
        "ssh_failed": ("failed_authentications", "failures_per_window_second"),
        "icmp_anomaly": ("echo_request_count", "window_pps"),
    }
    pairs = {
        "port_scan": (("unique_ports", "min_ports"),),
        "service_discovery": (("unique_paths", "min_paths"), ("error_paths", "min_errors")),
        "ssh_failed": (("failed_authentications", "min_failures"),),
        "icmp_anomaly": (("echo_request_count", "min_requests"),),
        "http_suspicious": (("unique_404_paths", "min_404_paths"), ("response_404_ratio", "min_404_ratio")),
    }
    with localcontext() as ctx:
        ctx.prec = 50
        if rule == "http_suspicious":
            denom = Decimal(decimal_text(obs["completed_exchanges"]))
            num = Decimal(decimal_text(obs["responses_404"]))
            field = "response_404_ratio"
        else:
            count, field = rate_fields[rule]
            num, denom = Decimal(decimal_text(obs[count])), window
        if denom <= 0 or num < 0:
            issues.append(f"{field}: invalid numerator or denominator")
        else:
            expected = num / denom
            actual = Decimal(decimal_text(obs[field]))
            # Permit ordinary rounding of repeating decimal divisions only.
            tolerance = max(Decimal("1e-12"), abs(expected) * Decimal("1e-12"))
            if abs(actual - expected) > tolerance:
                issues.append(f"{field}: differs from declared count divided by its denominator")
        for field, threshold in pairs[rule]:
            if relation(obs[field], thr[threshold]) == "below":
                issues.append(f"{field}: below configured minimum {threshold}")
    return issues


def reference_facts(alert, view):
    """Use full unsampled evidence. Return facts and selected input issues."""
    rule = alert["rule_id"]
    if rule not in PROFILES:
        raise ValueError(f"Unsupported rule: {rule}")
    issues = check_alert(alert) + check_measurements(alert)
    obs, thr, ev = alert["observed"], alert["thresholds"], alert["evidence"]
    scope = view["evidence_scope"]
    if scope["total_records"] != len(ev):
        raise ValueError("Evidence scope does not match the original alert")
    facts = {
        "source_ip": alert["source_ip"],
        "destination_ip": alert["destination_ip"],
        "destination_port": alert.get("destination_port"),
        "window_seconds": decimal_text(alert["window"]["seconds"]),
        "observed_span_seconds": decimal_text(obs.get("duration_seconds", obs.get("observed_span_seconds"))),
        "original_evidence_records": len(ev),
        "included_evidence_records": scope["included_records"],
        "input_integrity": "review_required" if issues else "selected_checks_passed",
    }
    if rule == "port_scan":
        facts.update(syn_count=obs["syn_count"], unique_ports=obs["unique_ports"],
                     min_ports=thr["min_ports"],
                     ports_threshold_relation=relation(obs["unique_ports"], thr["min_ports"]),
                     syn_per_window_second=decimal_text(obs["window_pps"]))
    elif rule == "service_discovery":
        facts.update(completed_exchanges=obs["completed_exchanges"], unique_paths=obs["unique_paths"],
                     error_paths=obs["error_paths"], error_responses=obs["error_responses"],
                     min_paths=thr["min_paths"], min_errors=thr["min_errors"],
                     paths_threshold_relation=relation(obs["unique_paths"], thr["min_paths"]),
                     error_paths_threshold_relation=relation(obs["error_paths"], thr["min_errors"]))
        facts.update(http_facts(ev))
    elif rule == "ssh_failed":
        facts.update(failed_authentications=obs["failed_authentications"], min_failures=thr["min_failures"],
                     failures_threshold_relation=relation(obs["failed_authentications"], thr["min_failures"]),
                     distinct_users=obs["distinct_users"], users=obs["users"],
                     failed_log_records=sum(e["kind"] == "ssh_log" and e.get("status") == "failed" for e in ev),
                     packet_context_records=sum(e["kind"] == "packet" for e in ev))
    elif rule == "icmp_anomaly":
        facts.update(echo_request_count=obs["echo_request_count"], min_requests=thr["min_requests"],
                     requests_threshold_relation=relation(obs["echo_request_count"], thr["min_requests"]),
                     echo_requests_per_window_second=decimal_text(obs["window_pps"]),
                     packet_evidence_records=sum(e["kind"] == "packet" for e in ev))
    else:
        facts.update(completed_exchanges=obs["completed_exchanges"], unique_404_paths=obs["unique_404_paths"],
                     responses_404=obs["responses_404"],
                     response_404_ratio_approx_6dp=rounded_6dp(obs["response_404_ratio"]),
                     min_404_ratio=decimal_text(thr["min_404_ratio"]), min_404_paths=thr["min_404_paths"],
                     paths_threshold_relation=relation(obs["unique_404_paths"], thr["min_404_paths"]),
                     ratio_threshold_relation=relation(obs["response_404_ratio"], thr["min_404_ratio"]))
        facts.update(http_facts(ev))
    # Copy only JSON-safe values, preserving source and types.
    return json.loads(json.dumps(facts, ensure_ascii=False, allow_nan=False)), issues


def compare_facts(expected, actual, path="observed_facts"):
    """Exact recursive comparison; bool and int are distinct, as are number/string."""
    if type(expected) is not type(actual):
        return [f"{path}: expected {type(expected).__name__}, got {type(actual).__name__}"]
    if isinstance(expected, dict):
        errors = []
        if set(expected) != set(actual):
            errors.append(f"{path}: missing keys {sorted(set(expected)-set(actual))}; unexpected keys {sorted(set(actual)-set(expected))}")
        for k in sorted(set(expected) & set(actual)):
            errors.extend(compare_facts(expected[k], actual[k], f"{path}.{k}"))
        return errors
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return [f"{path}: expected {len(expected)} items, got {len(actual)}"]
        errors = []
        for i, (e, a) in enumerate(zip(expected, actual)):
            errors.extend(compare_facts(e, a, f"{path}[{i}]"))
        return errors
    return [] if expected == actual else [f"{path}: value differs from reference"]

