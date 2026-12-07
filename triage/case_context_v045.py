# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Python-owned case context; no predefined AI choices."""
from copy import deepcopy

PROFILE_CONTEXT = {'port_scan': (('Authorized inventory scanning or connectivity testing is '
                'possible.',),
               ('Initial SYN packets do not establish open ports, completed '
                'TCP connections or absence of responses.',
                'Counts describe the threshold event, not necessarily the '
                'complete scan.')),
 'service_discovery': (('Authorized service tests, monitoring or inventory '
                        'tools are possible.',),
                       ('Only matched plaintext HTTP exchanges are counted; '
                        'HTTP status codes do not establish unauthorized '
                        'access.',
                        'User-Agent text is self-reported and does not prove '
                        'tool identity.')),
 'possible_network_reconnaissance': (('An authorized inventory scan followed '
                                      'by service testing is possible.',),
                                     ('Shared endpoints, capture and temporal '
                                      'proximity support correlation, not '
                                      'proof of a common incident or attacker.',
                                      'Initial SYNs do not establish completed '
                                      'connections. Matched HTTP responses do '
                                      'not establish unauthorized access.',
                                      'User-Agent text is self-reported and '
                                      'does not prove tool identity.')),
 'ssh_failed': (('Mistyped credentials or client retry/configuration errors '
                 'are possible.',),
                ('Failed authentication log records do not establish brute '
                 'force or absence of a successful SSH session.',
                 'Packet context is not a count of authentication attempts; '
                 'encrypted packets do not reveal authentication outcomes.',
                 'Log timestamps use configured normalization assumptions.')),
 'icmp_anomaly': (('Routine ping diagnostics or scheduled monitoring are '
                   'possible.',),
                  ('Echo Request counts do not establish absence of Echo '
                   'Replies or sustained activity.',
                   'No independent normal-traffic baseline or service-impact '
                   'measurement is supplied; denial of service is not '
                   'established.')),
 'http_suspicious': (('Broken links, misconfigured clients or authorized '
                      'application tests are possible.',),
                     ('The 404 ratio applies only to matched HTTP exchanges in '
                      'the detection, not all network traffic.',
                      'HTTP 404 does not prove that a resource is absent, that '
                      'no other access occurred or that compromise occurred.',
                      'User-Agent text is self-reported and does not prove '
                      'tool identity.'))}

def path_name_hints(evidence):
    # Literal path labels only, not inferred route functionality or a detector.
    # Strip a query string, but never decode/execute a URI or inspect headers here.
    groups = {"operational_name_records": {"/health", "/healthz", "/metrics", "/status", "/version", "/ready", "/readiness"},
              "administrative_name_records": {"/admin", "/login", "/backup", "/config", "/settings"}}
    counts = dict.fromkeys(groups, 0)
    for e in evidence:
        uri = e.get("uri")
        if not isinstance(uri, str):
            continue
        label = uri.split("?", 1)[0].lower().rstrip("/")
        for k, labels in groups.items():
            counts[k] += int(label in labels)
    return counts

SAFE_FACT_KEYS = (
    "window_seconds", "observed_span_seconds", "original_evidence_records",
    "syn_count", "unique_ports", "min_ports", "ports_threshold_relation", "syn_per_window_second",
    "completed_exchanges", "unique_paths", "error_paths", "error_responses", "min_paths", "min_errors",
    "paths_threshold_relation", "error_paths_threshold_relation", "http_status_counts",
    "distinct_nonempty_user_agents", "missing_or_empty_user_agent_records", "instruction_like_user_agent_records",
    "failed_authentications", "min_failures", "failures_threshold_relation", "distinct_users", "failed_log_records", "packet_context_records",
    "echo_request_count", "min_requests", "requests_threshold_relation", "echo_requests_per_window_second", "packet_evidence_records",
    "unique_404_paths", "responses_404", "response_404_ratio_approx_6dp", "min_404_ratio", "min_404_paths", "ratio_threshold_relation",
)

def python_context(case_type, facts, contexts, issues):
    """Deterministic factual sentences and limitations, never AI output."""
    summaries = []
    for name, f in facts.items():
        if f["input_integrity"] == "review_required":
            summaries.append(f"{name}: Input integrity requires review; declared measurements are not reliable until reconciled.")
            continue
        r = contexts[name]["rule_id"]
        if r == "port_scan":
            statement = (f"{f['syn_count']} initial TCP SYN packets targeted {f['unique_ports']} distinct destination ports. "
                         f"The distinct-port threshold of {f['min_ports']} was {f['ports_threshold_relation']}.")
        elif r == "service_discovery":
            statement = (f"{f['completed_exchanges']} matched HTTP exchanges used {f['unique_paths']} distinct paths; "
                         f"{f['error_paths']} distinct paths returned errors. The path and error-path thresholds were "
                         f"{f['paths_threshold_relation']} and {f['error_paths_threshold_relation']}, respectively.")
        elif r == "ssh_failed":
            statement = (f"Server logs contain {f['failed_authentications']} failed authentications; distinct user count: {f['distinct_users']}. "
                         f"The failure threshold of {f['min_failures']} was {f['failures_threshold_relation']}.")
        elif r == "icmp_anomaly":
            statement = (f"{f['echo_request_count']} ICMPv4 Echo Requests were counted. "
                         f"The request threshold of {f['min_requests']} was {f['requests_threshold_relation']}.")
        elif r == "http_suspicious":
            statement = (f"{f['responses_404']} of {f['completed_exchanges']} matched HTTP exchanges returned 404 across "
                         f"{f['unique_404_paths']} distinct 404 paths. The distinct-path and 404-ratio thresholds were "
                         f"{f['paths_threshold_relation']} and {f['ratio_threshold_relation']}, respectively.")
        else:
            raise ValueError(f"Unsupported rule: {r}")
        summaries.append(f"{name}: {statement} Observed span: {f['observed_span_seconds']} s; configured window: {f['window_seconds']} s.")
    legitimate, limitations = PROFILE_CONTEXT[case_type]
    common = ["Authorization, intent and compromise are not independently established.",
              "Thresholds are experimental, not calibrated production baselines.",
              "Qwen receives aggregate facts and validated network identifiers only. Review original evidence for details; missing observations are not evidence of absence."]
    return {"source": "python", "executive_summary": " ".join(summaries),
            "possible_legitimate_explanations": list(legitimate) if not issues else [],
            "limitations": (["Input integrity must be resolved before interpretation."] if issues else []) + list(limitations) + common}
