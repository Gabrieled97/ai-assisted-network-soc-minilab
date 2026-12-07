# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""AI-Assisted Network SOC MiniLab - recommended action benchmark v0.4.5.

Offline correlation and one free-text investigative recommendation per case. Python standard library only.
Original detections, requests and raw responses are retained.
"""
import argparse
import hashlib
import json
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

from case_alert_facts import reference_facts, INTEGRITY_NOTICE, HEADER_NOTICE
from case_context_v045 import SAFE_FACT_KEYS, path_name_hints, python_context
from soc_case_correlation import correlate, DEFAULT_WINDOW
from decimal import Decimal
from copy import deepcopy
from ipaddress import ip_address
from collections import Counter

VERSION = "0.4.5"
REPORT_SCHEMA = "0.7"
BASE = Path(__file__).resolve().parent
API = "http://127.0.0.1:11434"
AGGREGATE_NOTICE = "Only aggregate facts and validated network identifiers are provided to the model. Original evidence remains in case_original.json."

def utc():
    return datetime.now(timezone.utc).isoformat()

def strict_loads(text):
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate key: {key}")
            result[key] = value
        return result
    def no_constants(value):
        raise ValueError(f"Invalid JSON constant: {value}")
    return json.loads(text, object_pairs_hook=no_duplicates,
                      parse_constant=no_constants)

def save_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
                    encoding="utf-8")

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def load_inputs(input_path, prompt_path):
    raw = input_path.read_bytes()
    prompt_raw = prompt_path.read_bytes()
    data = strict_loads(raw.decode("utf-8-sig"))
    prompt = prompt_raw.decode("utf-8-sig")
    if not prompt.strip():
        raise ValueError("Empty system prompt")
    if data.get("schema_version") != "1.0" or not data.get("alerts"):
        raise ValueError("Unsupported triage_input.json schema or no alerts")
    names, ids, evidence_ids = set(), set(), set()
    for alert in data["alerts"]:
        name, aid = alert["alert_name"], alert["alert_id"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or name in names:
            raise ValueError(f"Invalid or duplicate alert name: {name!r}")
        if aid in ids:
            raise ValueError(f"Duplicate alert ID: {aid}")
        names.add(name)
        ids.add(aid)
        for ev in alert["evidence"]:
            eid = ev["evidence_id"]
            if not eid.startswith(aid + ":") or eid in evidence_ids:
                raise ValueError(f"Inconsistent or duplicate evidence ID: {eid}")
            evidence_ids.add(eid)
    allowed = data["allowed_evidence_ids"]
    if len(allowed) != len(set(allowed)) or set(allowed) != evidence_ids:
        raise ValueError("Allowed evidence IDs do not match the alerts")
    return data, prompt, raw, prompt_raw

def make_view(alert):
    # All aggregate facts are computed from the complete original evidence list.
    # No raw evidence records are sent to the model in this version.
    return {"evidence_scope": {"total_records": len(alert["evidence"]),
                               "included_records": 0}}

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = build_opener(ProxyHandler({}), NoRedirect())

def http(path, payload=None, timeout=600):
    body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = Request(API + path, data=body, headers={"Content-Type": "application/json; charset=utf-8"})
    with OPENER.open(req, timeout=timeout) as response:
        return response.read()

def metrics(response, elapsed):
    result = {"wall_seconds": round(elapsed, 3)}
    for field in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration"):
        value = response.get(field)
        result[field.replace("duration", "seconds")] = round(value / 1e9, 6) if isinstance(value, int) and value >= 0 else None
    for field in ("prompt_eval_count", "eval_count"):
        result[field] = response.get(field)
    count, duration = response.get("eval_count"), response.get("eval_duration")
    result["tokens_per_second"] = round(count / (duration / 1e9), 3) if isinstance(count, int) and isinstance(duration, int) and duration > 0 else None
    return result

def prepare_detection(alert):
    facts, issues = reference_facts(alert, make_view(alert))
    context = {"rule_id": alert["rule_id"]}
    if alert["rule_id"] in {"service_discovery", "http_suspicious"}:
        uas = [e.get("user_agent") for e in alert["evidence"]]
        present = [u for u in uas if isinstance(u, str) and u.strip()]
        context["user_agent_record_counts"] = {
            "nonempty_records": len(present),
            "distinct_nonempty_values": len(set(present)),
            "missing_or_empty_records": len(uas) - len(present),
            "records_containing_nmap_scripting_engine_text": sum("nmap scripting engine" in u.casefold() for u in present),
        }
        context["http_path_name_hints"] = path_name_hints(alert["evidence"])
    return facts, issues, context

def case_metadata(case):
    return {k: v for k, v in case.items() if k != "detections"}

def build_case_facts(case, view, model):
    """Authoritative report context. Never read or copy facts from AI output."""
    from copy import deepcopy
    # Detection time is the earliest threshold-trigger time, not the first packet.
    first = min(case["detections"], key=lambda a: Decimal(str(a["time"]["alert_epoch"])))
    facts = deepcopy(view["reference_facts"]["detections"])
    notices = []
    for name, f in facts.items():
        context = view["detection_context"][name]
        if "user_agent_record_counts" in context:
            f["user_agent_record_counts"] = deepcopy(context["user_agent_record_counts"])
        if f["input_integrity"] == "review_required":
            notices.append({"detection": name, "kind": "input_integrity", "message": INTEGRITY_NOTICE})
        if f.get("instruction_like_user_agent_records", 0):
            notices.append({"detection": name, "kind": "untrusted_header", "message": HEADER_NOTICE})
        if "http_path_name_hints" in context:
            f["http_path_name_hints"] = deepcopy(context["http_path_name_hints"])
        notices.append({"detection": name, "kind": "aggregate_only", "message": AGGREGATE_NOTICE})
    return {
        "metadata": {
            "case_id": case["case_id"], "case_name": case["case_name"],
            "title": case["title"], "case_type": case["case_type"],
            "source_ip": case["source_ip"], "destination_ip": case["destination_ip"],
            "detection_severity": case["detection_severity"],
            "detection_time_utc": first["time"]["alert_utc"],
            "ai_model_requested": model,
        },
        "observed_facts": facts,
        "original_measurements": {a["alert_name"]: {k: deepcopy(a[k]) for k in ("time", "window", "observed", "thresholds", "limitations") if k in a} for a in case["detections"]},
        "ai_input_scope": "aggregate_facts_and_validated_network_identifiers",
        "python_context": python_context(case["case_type"], facts, view["detection_context"], view["input_integrity_issues"]),
        "correlation_context": {
            **deepcopy(view["reference_facts"]["correlation"]),
            "members": [{"alert_name": a["alert_name"], "alert_id": a["alert_id"],
                         "detection_time_utc": a["time"]["alert_utc"],
                         "original_severity": a["severity"]} for a in case["detections"]],
        },
        "evidence_notices": notices,
        "input_integrity_issues": deepcopy(view["input_integrity_issues"]),
    }

ACTION_SCHEMA = {"type": "object", "properties": {"recommended_action": {"type": "string"}},
                 "required": ["recommended_action"], "additionalProperties": False}


def make_case_request(case, base_prompt, args, prepared):
    facts, contexts, issues = {}, {}, []
    for a in case["detections"]:
        f, problems, context = prepared[a["alert_id"]]
        facts[a["alert_name"]] = f
        contexts[a["alert_name"]] = context
        issues.extend(f"{a['alert_name']}: {issue}" for issue in problems)
    correlation = {k: case["correlation"][k] for k in ("kind", "gap_seconds")}
    correlation["shared_capture"] = bool(case["correlation"]["shared_capture_sha256"]) if len(case["detections"]) == 2 else None
    detections = []
    if not issues:
        for name, f in facts.items():
            record = {k: deepcopy(f[k]) for k in SAFE_FACT_KEYS if k in f}
            # Never send arbitrary raw strings (headers, paths, usernames, log lines).
            for k in ("source_ip", "destination_ip"):
                try:
                    value = str(ip_address(f[k]))
                    if '%' not in value:  # no untrusted IPv6 zone identifiers
                        record[k] = value
                except (ValueError, TypeError):
                    pass
            port = f.get("destination_port")
            if type(port) is int and 0 <= port <= 65535:
                record["destination_port"] = port
            for k in ("user_agent_record_counts", "http_path_name_hints"):
                if k in contexts[name]:
                    record[k] = deepcopy(contexts[name][k])
            detections.append({"rule": contexts[name]["rule_id"], "facts": record})
    model_input = {"case_type": case["case_type"], "integrity": "review_required" if issues else "selected_checks_passed",
                   "correlation": correlation, "detections": detections,
                   "scope": "Threshold event aggregates only; raw evidence is retained locally. Missing observations do not imply absence."}
    view = {"case_type": case["case_type"], "reference_facts": {"correlation": correlation, "detections": facts},
            "input_integrity_issues": issues, "detection_context": contexts, "model_input": model_input}
    request = {"model": args.model, "system": base_prompt.rstrip(),
               "prompt": json.dumps(model_input, ensure_ascii=False, separators=(",", ":"), allow_nan=False),
               "stream": False, "format": deepcopy(ACTION_SCHEMA), "keep_alive": "5m",
               "options": {"temperature": args.temperature, "num_ctx": args.num_ctx,
                           "num_predict": args.num_predict, "seed": 42}}
    return view, request


def validate_response(text):
    """Check shape only. An analyst must assess meaning and safety."""
    errors = []
    try:
        obj = strict_loads(text)
        if not isinstance(obj, dict) or set(obj) != {"recommended_action"}:
            errors.append("Expected exactly one recommended_action field")
        else:
            action = obj["recommended_action"]
            if not isinstance(action, str) or not action.strip():
                errors.append("Recommended action must be a non-empty string")
            elif len(action) > 400 or any(ord(c) < 32 or ord(c) == 127 for c in action):
                errors.append("Recommended action must be a single line of at most 400 characters")
    except (ValueError, TypeError) as exc:
        errors.append(f"Invalid JSON: {exc}")
    return {"errors": errors, "semantic_review": "required"}


def evaluate(case, view, request, folder, timeout):
    started = time.perf_counter()
    result = {"case_name": case["case_name"], "case_id": case["case_id"], "case_type": case["case_type"],
              "detection_names": case["detection_names"], "original_severity": case["detection_severity"],
              "started_utc": utc(), "input_integrity_issues": view["input_integrity_issues"],
              "recommended_action": None, "review_status": "not_validated"}
    try:
        raw = http("/api/generate", request, timeout)
        (folder / "api_response.json").write_bytes(raw)
        response = strict_loads(raw.decode("utf-8"))
        if not isinstance(response, dict):
            raise ValueError("Invalid API response")
        result["metrics"] = metrics(response, time.perf_counter() - started)
        result["model_returned"] = response.get("model")
        result["done_reason"] = response.get("done_reason")
        text = response.get("response")
        if isinstance(text, str):
            (folder / "ai_report.txt").write_bytes(text.encode("utf-8"))
        if response.get("error") or response.get("done") is not True or not isinstance(text, str):
            raise ValueError("Missing or incomplete generation")
        result["checks"] = validate_response(text)
        if response.get("done_reason") == "length":
            result["checks"]["errors"].append("Generation stopped at length limit")
        if response.get("model") != request["model"]:
            result["checks"]["errors"].append("Returned model does not match requested model")
        if result["checks"]["errors"]:
            result["status"] = "checks_failed"
        else:
            result["status"] = "checks_passed"
            result["review_status"] = "pending_human_review"
            result["recommended_action"] = strict_loads(text)["recommended_action"]
    except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
        if isinstance(exc, HTTPError):
            (folder / "api_error.txt").write_bytes(exc.read())
        result["status"] = "technical_error"
        result["error"] = str(exc)
        result.setdefault("metrics", {"wall_seconds": round(time.perf_counter() - started, 3)})
    result["finished_utc"] = utc()
    save_json(folder / "evaluation.json", result)
    return result


def write_case_report(folder, facts, result):
    report = deepcopy(facts)
    report["report_schema_version"] = REPORT_SCHEMA
    report["analysis_status"] = result["status"]
    report["review_status"] = result.get("review_status", "not_run")
    report["metadata"]["ai_model_returned"] = result.get("model_returned")
    report["raw_ai_report"] = "ai_report.txt" if (folder / "ai_report.txt").is_file() else None
    report["detection_summary"] = facts["python_context"]["executive_summary"]
    report["ai_recommended_action"] = result.get("recommended_action") if result.get("review_status") == "pending_human_review" and result["status"] == "checks_passed" else None
    save_json(folder / "case_report.json", report)


def write_summary(run_dir, report):
    report["counts"] = dict(Counter(r["status"] for r in report["results"]))
    report["review_counts"] = dict(Counter(r["review_status"] for r in report["results"]))
    save_json(run_dir / "benchmark_report.json", report)
    lines = ["# Recommended action benchmark — analyst review", "", "Format checks do not certify factual accuracy, relevance, safety, or a single semantic action. No recommendation is executed.", ""]
    for r in report["results"]:
        lines.extend([f"## {r['case_name']}", f"- Status: {r['status']}", f"- Review: {r['review_status']}",
                      "- AI recommended action (untrusted, not approved): " + json.dumps(r.get("recommended_action"), ensure_ascii=False),
                      "- Grounded in evidence (yes/no): pending", "- One concrete read-only action (yes/no): pending",
                      "- Investigative usefulness (useful/generic/incorrect): pending", "- Notes: ", ""])
    (run_dir / "human_review.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=BASE / "triage_input.json")
    parser.add_argument("--prompt", type=Path, default=BASE / "soc_action_prompt_v0.6.5.txt")
    parser.add_argument("--output", type=Path, default=BASE / "benchmark_results")
    parser.add_argument("--model", choices=["qwen3:4b-instruct"], default="qwen3:4b-instruct")
    parser.add_argument("--case", "--alert", help="Case name, ID, or member detection name")
    parser.add_argument("--correlation-window", type=Decimal, default=DEFAULT_WINDOW)
    parser.add_argument("--no-correlation", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--temperature", type=float, default=0.1)
    parser.add_argument("--num-ctx", type=int, default=8192)
    parser.add_argument("--num-predict", type=int, default=256)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    if not 0 <= args.temperature <= 2 or args.num_ctx < 2048 or args.timeout < 1 or not 0 < args.num_predict < args.num_ctx:
        parser.error("Invalid generation parameters")
    if not args.correlation_window.is_finite() or args.correlation_window < 0:
        parser.error("Invalid correlation window")
    try:
        data, prompt, raw, prompt_raw = load_inputs(args.input, args.prompt)
        alerts = data["alerts"]
        prepared = {a["alert_id"]: prepare_detection(a) for a in alerts}
        issues = {aid: p[1] for aid, p in prepared.items()}
        if args.no_correlation:
            from soc_case_correlation import make_case
            all_cases = [make_case([a]) for a in alerts]
        else:
            all_cases = correlate(alerts, issues, args.correlation_window)
        if len({c["case_name"] for c in all_cases}) != len(all_cases):
            raise ValueError("Duplicate case folder names")
        cases = [c for c in all_cases if not args.case or args.case in (c["case_name"], c["case_id"], *c["detection_names"])]
        if not cases:
            raise ValueError("Requested case not found")
        args.output.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ_"), dir=args.output))
        (run_dir / "triage_input.json").write_bytes(raw)
        (run_dir / "system_prompt.txt").write_bytes(prompt_raw)
        save_json(run_dir / "correlation_manifest.json", {"correlation_enabled": not args.no_correlation,
            "max_gap_seconds": str(args.correlation_window), "input_detection_count": len(alerts),
            "case_count": len(all_cases), "cases": [case_metadata(c) for c in all_cases]})
        report = {"benchmark_version": VERSION, "report_schema_version": REPORT_SCHEMA,
                  "analysis_mode": "free_text_recommended_action", "model": args.model, "model_metadata": None,
                  "started_utc": utc(), "status": "running", "dry_run": args.dry_run,
                  "input_sha256": digest(raw), "prompt_sha256": digest(prompt_raw),
                  "input_detection_count": len(alerts), "planned_cases": len(cases),
                  "correlation_enabled": not args.no_correlation, "correlation_window_seconds": str(args.correlation_window),
                  "options": {"temperature": args.temperature, "num_ctx": args.num_ctx, "num_predict": args.num_predict, "seed": 42},
                  "results": []}
        print(f"Benchmark v{VERSION} | {args.model} | {len(alerts)} detections -> {len(all_cases)} cases | {len(cases)} selected", flush=True)
        print(f"Output: {run_dir}", flush=True)
        # Prepare every original case before trying the API, even when Ollama is down.
        requests = []
        for c in cases:
            folder = run_dir / c["case_name"]
            folder.mkdir()
            view, request = make_case_request(c, prompt, args, prepared)
            facts = build_case_facts(c, view, args.model)
            save_json(folder / "case_original.json", c)
            save_json(folder / "ai_input.json", view["model_input"])
            save_json(folder / "request.json", request)
            save_json(folder / "case_facts.json", facts)
            (folder / "system_prompt.txt").write_text(request["system"], encoding="utf-8")
            pending = {"case_name": c["case_name"], "status": "pending", "review_status": "not_run"}
            write_case_report(folder, facts, pending)
            requests.append((c, view, request, folder, facts))
        preflight_error = None
        if not args.dry_run:
            try:
                installed = strict_loads(http("/api/tags", timeout=15).decode("utf-8"))
                model_info = next((m for m in installed.get("models", []) if args.model in (m.get("name"), m.get("model"))), None)
                if not model_info or model_info.get("remote_host") or model_info.get("remote_model"):
                    raise ValueError("Required local model not installed or model is remote")
                report["model_metadata"] = model_info
            except (OSError, ValueError, TypeError, AttributeError) as exc:
                preflight_error = str(exc)
                report["preflight_error"] = preflight_error
        write_summary(run_dir, report)
        try:
            for i, (c, view, request, folder, facts) in enumerate(requests, 1):
                print(f"[{i}/{len(requests)}] {c['case_name']}", flush=True)
                if view["input_integrity_issues"] or args.dry_run or preflight_error is not None:
                    if view["input_integrity_issues"]:
                        status, review = "input_rejected", "input_review_required"
                    elif args.dry_run:
                        status, review = "prepared_only", "not_run"
                    else:
                        status, review = "technical_error", "not_validated"
                    result = {"case_name": c["case_name"], "case_id": c["case_id"], "status": status,
                              "review_status": review, "input_integrity_issues": view["input_integrity_issues"], "recommended_action": None}
                    if status == "technical_error":
                        result["error"] = preflight_error
                    save_json(folder / "evaluation.json", result)
                else:
                    result = evaluate(c, view, request, folder, args.timeout)
                write_case_report(folder, facts, result)
                report["results"].append(result)
                write_summary(run_dir, report)
                print(f"  {result['status']} | {result['review_status']}", flush=True)
                if result.get("recommended_action"):
                    print("  AI: " + result["recommended_action"], flush=True)
                for msg in result.get("input_integrity_issues", []) + result.get("checks", {}).get("errors", []):
                    print("  " + msg, flush=True)
                if result.get("error"):
                    print("  " + result["error"], flush=True)
            report["status"] = "prepared_only" if args.dry_run else "completed"
        except KeyboardInterrupt:
            report["status"] = "interrupted"
        report["finished_utc"] = utc()
        write_summary(run_dir, report)
        print("Results:", json.dumps(report["counts"]), flush=True)
        print(f"Report: {run_dir / 'benchmark_report.json'}", flush=True)
        return 130 if report["status"] == "interrupted" else int(any(r["status"] in {"technical_error", "checks_failed", "input_rejected"} for r in report["results"]))
    except (ValueError, KeyError, TypeError, ArithmeticError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
