# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate a read-only, offline SOC dashboard from schema 0.7 case reports."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from html import escape
import json
import os
from pathlib import Path
import tempfile


def e(value):
    return escape('—' if value is None else str(value), quote=True)


def pretty(value):
    return e(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))


def load_reports(state):
    cases = state / 'cases'
    if not cases.is_dir():
        raise ValueError('Cases directory not found; check --state.')
    reports, warnings = [], []
    for folder in sorted(cases.glob('case-*')):
        if not folder.is_dir():
            continue
        try:
            if not (folder / 'ready.json').is_file():
                raise ValueError('Case not marked ready')
            data = json.loads((folder / 'case_report.json').read_text(encoding='utf-8-sig'),
                              parse_constant=lambda v: (_ for _ in ()).throw(ValueError('Invalid JSON constant')))
            if not isinstance(data, dict) or data.get('report_schema_version') != '0.7':
                raise ValueError('Unsupported report schema')
            # Reject non-finite numeric values before rendering.
            json.dumps(data, allow_nan=False)
            meta = data.get('metadata')
            if not isinstance(meta, dict) or meta.get('case_id') != folder.name:
                raise ValueError('Case identity mismatch')
            for k in ('case_name', 'title', 'detection_time_utc', 'detection_severity'):
                if not isinstance(meta.get(k), str) or not meta[k]:
                    raise ValueError('Missing metadata: ' + k)
            for k in ('analysis_status', 'review_status'):
                if not isinstance(data.get(k), str):
                    raise ValueError('Missing status: ' + k)
            if not isinstance(data.get('observed_facts'), dict) or not isinstance(data.get('correlation_context'), dict):
                raise ValueError('Missing case facts or correlation context')
            reports.append(data)
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            warnings.append(f'{folder.name}: {exc}')
    reports.sort(key=lambda r: r['metadata']['detection_time_utc'], reverse=True)
    return reports, warnings


CSS = """
:root{color-scheme:dark;--bg:#0b1220;--panel:#131e30;--panel2:#18263a;--line:#2c3b50;--text:#eef4fc;--muted:#a9bad0;--cyan:#69d5e8;--green:#73d8a7;--amber:#f2c477;--red:#ff9b9b;--blue:#94baff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,Segoe UI,sans-serif}main{max-width:1440px;margin:auto;padding:28px 28px 40px}header{display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:20px}h1{font-size:clamp(25px,3vw,34px);line-height:1.15;margin:4px 0 6px;letter-spacing:-.7px}h2{font-size:19px;margin:0 0 12px}h3{font-size:16px;margin:0 0 8px}p{margin:6px 0 10px}.eyebrow{font-size:11px;letter-spacing:1.7px;color:var(--cyan);font-weight:750}.muted{color:var(--muted)}.small,small{font-size:12px;color:var(--muted)}.stamp{font-size:12px;color:var(--muted);text-align:right}nav{display:flex;gap:12px;flex-wrap:wrap;margin-top:8px}a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}a:focus-visible,summary:focus-visible{outline:2px solid var(--cyan);outline-offset:3px}.panel,.metric,article,.notice{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}.section{margin:22px 0}.sectionhead{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0}.metric{padding:14px 16px}.metric strong{display:block;font-size:30px;font-weight:720;line-height:1.2;color:var(--cyan);margin:7px 0 2px}.metric .label{font-size:12px;color:var(--muted);font-weight:600}.metric.good strong{color:var(--green)}.metric.review strong{color:var(--amber)}.metric.error strong{color:var(--red)}.attack-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:10px}.tech{background:var(--panel2);border:1px solid var(--line);padding:14px;border-radius:9px;min-width:0;overflow-wrap:anywhere}.tech .num{float:right;font-size:25px;font-weight:700;color:var(--cyan);line-height:1.1;margin-left:10px}.tech h3{margin:4px 0;font-size:15px}.tech .tid{font:600 12px ui-monospace,Consolas,monospace;color:var(--cyan)}.tech .track{margin-top:13px}.tech.unmapped .num,.tech.unmapped .tid{color:var(--muted)}.charts{display:grid;grid-template-columns:1.3fr 1fr;gap:12px}.chart-row{display:grid;grid-template-columns:minmax(125px,1.3fr) minmax(70px,1fr) 24px;align-items:center;gap:10px;margin:10px 0}.chart-row .label{font-size:12px;overflow-wrap:anywhere}.track{height:8px;background:#26374c;border-radius:20px;overflow:hidden}.fill{height:100%;background:var(--cyan);border-radius:20px}.fill.medium{background:var(--amber)}.fill.high,.fill.critical{background:var(--red)}.fill.low{background:var(--blue)}.fill.info{background:var(--muted)}.fill.good{background:var(--green)}.fill.review{background:var(--amber)}.fill.other{background:var(--muted)}.count{font-variant-numeric:tabular-nums;text-align:right;font-size:12px}.notice{margin:16px 0;border-left:3px solid var(--amber);font-size:12px;color:var(--muted);padding:11px 15px}.notice strong{color:var(--text)}.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:12px}table{width:100%;border-collapse:collapse;text-align:left;background:var(--panel);font-size:13px}th,td{padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:middle}th{font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);background:var(--panel2)}tr:last-child td{border-bottom:0}td:first-child{min-width:190px}td .sub{display:block;font-size:11px;color:var(--muted);margin-top:3px;overflow-wrap:anywhere}.case-name{font-weight:650}.tag{display:inline-flex;align-items:center;gap:5px;border:1px solid var(--line);padding:3px 8px;border-radius:5px;font-size:11px;color:var(--muted);white-space:normal;margin:2px 3px 2px 0}.tag.good{color:var(--green);border-color:#315c50;background:#18342f}.tag.review,.tag.medium{color:var(--amber);border-color:#675335;background:#302a23}.tag.high,.tag.critical,.tag.error{color:var(--red);border-color:#74434b;background:#38232e}.tag.low{color:var(--blue)}.tag.candidate{color:var(--cyan)}.tag.info{color:var(--muted)}.network{display:flex;align-items:center;gap:9px;flex-wrap:wrap;font:12px ui-monospace,Consolas,monospace}.network span{color:var(--muted)}article{margin:12px 0;scroll-margin-top:12px;overflow-wrap:anywhere}article:target{border-color:var(--cyan)}.case-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}article h3{font-size:19px;margin:3px 0 6px}.case-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:9px;margin:12px 0}.mini{background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:10px 12px;overflow-wrap:anywhere}.mini strong{display:block;font-size:14px;margin-top:3px}.mini .small{font-size:11px}.split{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:14px 0}.inner{background:var(--bg);border:1px solid var(--line);padding:14px;border-radius:8px;min-width:0}.inner h4{margin:0 0 6px;font-size:13px}.action{border-left:3px solid var(--cyan)}.action p{white-space:pre-wrap}.correlation-flow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0}.node{padding:7px 9px;border:1px solid var(--line);border-radius:6px;background:var(--panel2);font-size:12px}.arrow{color:var(--cyan)}details{border-top:1px solid var(--line);margin-top:10px;padding-top:10px}summary{cursor:pointer;color:var(--cyan);font-weight:600}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:12px;border-radius:6px;font:12px/1.5 ui-monospace,Consolas,monospace}footer{margin-top:26px;color:var(--muted);font-size:12px}code{overflow-wrap:anywhere}ul{padding-left:22px}.definition{margin:10px 0;font-size:12px;color:var(--muted)}
.integrity-section{margin:14px 0}.integrity-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:9px}.integrity-tile{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:12px;min-width:0}.integrity-tile .tag{margin-top:7px}.integrity-tile h4{margin:0 0 5px;font-size:13px}.integrity-tile p{margin:5px 0 0;font-size:12px;color:var(--muted)}
@media(max-width:850px){.charts,.split{grid-template-columns:1fr}main{padding:18px 14px}.stamp{text-align:left}}@media(max-width:420px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:12px}.metric strong{font-size:26px}.panel,article{padding:13px}.chart-row{grid-template-columns:minmax(100px,1fr) 1fr 20px;gap:6px}}
"""

ANALYSIS = {'checks_passed': ('AI Validation Passed', 'good'),
            'checks_failed': ('AI Validation Failed', 'error'),
            'input_rejected': ('Input Rejected', 'error'),
            'technical_error': ('Technical Error', 'error'),
            'pending': ('Awaiting AI Analysis', 'review')}
REVIEW = {'pending_human_review': ('Awaiting Analyst Review', 'review'),
          'input_review_required': ('Input Review Required', 'review'),
          'not_validated': ('Not Validated', 'error'), 'not_run': ('Not Run', 'info')}
DETECTION_NAMES = {'PORT-SCAN-001': 'TCP Port Scanning', 'SERVICE-001': 'Service Discovery',
                   'SSH-001': 'SSH Failed Login', 'ICMP-001': 'Anomalous ICMP Traffic',
                   'HTTP-001': 'Suspicious HTTP Requests'}
SEVERITY = ('critical', 'high', 'medium', 'low', 'info')


def tag(label, tone='info'):
    # Only caller-selected constant tones are used in CSS classes.
    return f'<span class="tag {e(tone)}">{e(label)}</span>'


def status_tag(value, mapping):
    label, tone = mapping.get(value, (value, 'info'))
    return tag(label, tone)


def severity_tag(value):
    return tag(value.capitalize(), value if value in SEVERITY else 'info')


def short_time(value):
    # Display a concise UTC time; full original timestamp remains in details.
    if len(value) >= 20 and value.endswith('Z') and value[10:11] == 'T':
        return value[:10] + ' ' + value[11:19]
    return value


def bar(n, total, tone=''):
    width = min(100, max(0, round(100*n/total, 2))) if total else 0
    return f'<div class="track" aria-hidden="true"><div class="fill {e(tone)}" style="width:{width}%"></div></div>'


def chart_row(label, n, total, tone=''):
    return f'<div class="chart-row"><span class="label">{e(label)}</span>{bar(n,total,tone)}<span class="count">{n}</span></div>'


def mitre_items(report):
    mapping = report.get('mitre_attack_by_detection')
    if not isinstance(mapping, dict):
        return {}
    return mapping


def mitre_tags(report):
    parts = []
    for name,item in mitre_items(report).items():
        if not isinstance(item, dict):
            parts.append(tag(f'{name}: Invalid mapping'))
            continue
        status = item.get('status')
        techniques = item.get('techniques')
        ids = [str(t.get('technique_id','—')) for t in techniques if isinstance(t,dict)] if isinstance(techniques,list) else []
        label = ', '.join(ids) or ('Not mapped' if status == 'not_mapped' else 'Not available')
        parts.append(tag(label + (' · candidate' if status == 'candidate' else ''), 'candidate' if status == 'candidate' else 'info'))
    return ''.join(dict.fromkeys(parts)) or tag('Not available')


def collect_stats(reports):
    detections, techniques, names, mapping_states = Counter(), Counter(), {}, Counter()
    member_total = 0
    for r in reports:
        members = r['correlation_context'].get('members', [])
        if not isinstance(members,list):
            continue
        mapping = mitre_items(r)
        for member in members:
            member_total += 1
            name = member.get('alert_name','Unknown detection') if isinstance(member,dict) else 'Unknown detection'
            name = name if isinstance(name,str) else 'Unknown detection'
            detections[name] += 1
            item = mapping.get(name)
            if not isinstance(item,dict):
                mapping_states['Not available'] += 1
                continue
            status = item.get('status')
            if status != 'candidate':
                mapping_states['Not mapped' if status == 'not_mapped' else 'Not available'] += 1
                continue
            ts = item.get('techniques')
            seen = set()
            for t in ts if isinstance(ts,list) else []:
                if not isinstance(t,dict):
                    continue
                tid = t.get('technique_id')
                if not isinstance(tid,str) or not tid or tid in seen:
                    continue
                seen.add(tid)
                techniques[tid] += 1
                names.setdefault(tid, (t.get('technique_name','Unknown technique'), t.get('tactic_name','Unknown tactic'), t.get('tactic_id','—')))
            mapping_states['Candidate mapping' if seen else 'Not available'] += 1
    return member_total, detections, techniques, names, mapping_states


def evidence_handling(report):
    """Display report-provided integrity/scope, without inferring missing checks."""
    issues = report.get('input_integrity_issues')
    if isinstance(issues, list) and issues:
        integrity = tag(f'{len(issues)} issue(s) reported', 'error')
        desc = 'Review the reported input issues before relying on this case.'
    elif isinstance(issues, list):
        integrity = tag('No issues detected', 'good')
        desc = 'No issues reported by the implemented input checks; not proof of complete integrity.'
    else:
        integrity = tag('Not available')
        desc = 'The report does not provide a valid list of input integrity issues.'
    notices = report.get('evidence_notices')
    aggregate = isinstance(notices, list) and any(
        isinstance(n, dict) and n.get('kind') == 'aggregate_only' for n in notices)
    scope = report.get('ai_input_scope')
    if scope == 'aggregate_facts_and_validated_network_identifiers' or (scope is None and aggregate):
        scope_label = 'Aggregated facts & validated network identifiers'
        scope_desc = 'Original evidence is not passed directly to the AI under this scope.'
    elif scope is None:
        scope_label = 'Not available'
        scope_desc = 'The report does not specify the AI evidence scope.'
    else:
        scope_label = 'See technical details'
        scope_desc = 'Reported scope: ' + str(scope)
    evidence_label = 'case_original.json'
    evidence_desc = ('Retention indicated by the report; file presence is not checked here.' if aggregate
                     else 'Refer to the case folder for original evidence; file presence is not checked here.')
    return ('<section class="integrity-section"><h3>Data Integrity &amp; Evidence Handling</h3>'
            '<div class="integrity-grid"><div class="integrity-tile"><h4>Input Integrity</h4>' + integrity + '<p>' + e(desc) + '</p></div>'
            '<div class="integrity-tile"><h4>AI Evidence Scope</h4><strong>' + e(scope_label) + '</strong><p>' + e(scope_desc) + '</p></div>'
            '<div class="integrity-tile"><h4>Original Evidence</h4><strong><code>' + e(evidence_label) + '</code></strong><p>' + e(evidence_desc) + '</p></div></div></section>')


def render(reports, warnings, generated=None):
    generated = generated or datetime.now(timezone.utc).isoformat(timespec='seconds')
    counts = Counter(r['analysis_status'] for r in reports)
    correlated = sum(r['correlation_context'].get('kind') == 'possible_reconnaissance' for r in reports)
    members, detections, techniques, technique_names, mapping_states = collect_stats(reports)
    pending = sum(r['review_status'] == 'pending_human_review' for r in reports)
    severities = Counter(r['metadata']['detection_severity'].lower() for r in reports)
    metrics = [('Security Cases',len(reports),'','Investigative cases'),('Detection Members',members,'','Alerts across cases'),('Correlated Cases',correlated,'','Multi-alert investigations'),('AI Validation Passed',counts['checks_passed'],'good' if reports and counts['checks_passed']==len(reports) else '','Automatic checks'),('Awaiting Analyst Review',pending,'review' if pending else '','Human review required'),('Read Warnings',len(warnings),'error' if warnings else '','Report loading issues')]
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
           '<title>AI-Assisted Network SOC MiniLab | Dashboard</title><style>', CSS, '</style></head><body><main id="inventory-top">',
           '<header><div><div class="eyebrow">AI-ASSISTED NETWORK SOC MINILAB</div><h1>Security Operations Dashboard</h1><p class="muted">Network detection &amp; AI-assisted investigation</p><nav aria-label="Dashboard navigation"><a href="#attack">MITRE ATT&amp;CK</a><a href="#overview">Overview</a><a href="#cases">Security Cases</a></nav></div><div class="stamp">READ-ONLY REPORT VIEWER<br>Generated (UTC): ',e(generated),'</div></header>',
           '<section id="attack" class="panel"><div class="sectionhead"><h2>MITRE ATT&amp;CK</h2><span class="small">Candidate mappings · detection members</span></div><div class="attack-grid">']
    for tid,n in sorted(techniques.items(),key=lambda kv:(-kv[1],kv[0])):
        name,tactic,tactic_id = technique_names[tid]
        out.append(f'<div class="tech"><span class="num">{n}</span><div class="tid">{e(tid)}</div><h3>{e(name)}</h3><div class="small">{e(tactic)} · {e(tactic_id)}</div>{bar(n,members)}</div>')
    for label in ('Not mapped','Not available'):
        n = mapping_states[label]
        if n:
            out.append(f'<div class="tech unmapped"><span class="num">{n}</span><div class="tid">{e(label.upper())}</div><h3>{e(label)}</h3><div class="small">No candidate technique displayed</div>{bar(n,members,"other")}</div>')
    if not members:
        out.append('<div class="small">No detection members available.</div>')
    out.append('</div><p class="definition">Mappings describe possible behavior, not confirmed attacks. Counts are per detection member; a member may have multiple candidate techniques.</p></section><section id="overview" class="section"><h2>Investigation overview</h2><div class="metrics">')
    for label,n,tone,desc in metrics:
        out.append(f'<div class="metric {tone}"><div class="label">{e(label)}</div><strong>{n}</strong><div class="small">{e(desc)}</div></div>')
    out.append('</div><div class="charts"><div class="panel"><div class="sectionhead"><h3>Detection distribution</h3><span class="small">{}</span></div>'.format(f'{members} members'))
    for name,n in sorted(detections.items(),key=lambda kv:(-kv[1],kv[0])):
        out.append(chart_row(DETECTION_NAMES.get(name,name),n,members))
    if not detections:
        out.append('<p class="small">No detection members.</p>')
    out.append('</div><div class="panel"><h3>Case severity</h3>')
    for name in SEVERITY + tuple(sorted(set(severities)-set(SEVERITY))):
        out.append(chart_row(name.capitalize(),severities[name],len(reports),name if name in SEVERITY else 'other'))
    out.append('<h3 style="margin-top:18px">AI validation status</h3>')
    for status,n in sorted(counts.items()):
        label,tone = ANALYSIS.get(status,(status,'other'))
        out.append(chart_row(label,n,len(reports),tone if tone in ('good','review') else 'other'))
    if not counts:
        out.append('<p class="small">No case reports.</p>')
    out.append('</div></div></section><div class="notice"><strong>Read-only reports.</strong> Regenerate this page to see new cases. No live health or delivery acknowledgement. Empty results do not prove the absence of threats. AI validation is not confirmation of factual accuracy or malicious activity. All AI recommendations require human review; no response is executed.</div>')
    if warnings:
        out.append('<div class="notice"><strong>Some reports could not be loaded.</strong><ul>' + ''.join('<li>'+e(w)+'</li>' for w in warnings) + '</ul></div>')
    out.append('<section id="cases" class="section"><div class="sectionhead"><h2>Security Cases</h2><span class="small">Newest first · select a case for investigation details</span></div>')
    if not reports:
        out.append('<p>No readable case reports.</p></section>')
    else:
        out.append('<div class="table-wrap"><table><thead><tr><th>Investigation</th><th>Detected (UTC)</th><th>Severity</th><th>Source → Destination</th><th>ATT&amp;CK</th><th>AI / Analyst</th></tr></thead><tbody>')
        for i,r in enumerate(reports):
            m = r['metadata']
            out.append(f'<tr><td><a class="case-name" href="#case-{i}">{e(m["title"])}</a><span class="sub">{e(m["case_name"])}</span></td><td title="{e(m["detection_time_utc"])}">{e(short_time(m["detection_time_utc"]))}</td><td>{severity_tag(m["detection_severity"])}</td><td><div class="network">{e(m.get("source_ip"))}<span>→</span>{e(m.get("destination_ip"))}</div></td><td>{mitre_tags(r)}</td><td>{status_tag(r["analysis_status"],ANALYSIS)}<br>{status_tag(r["review_status"],REVIEW)}</td></tr>')
        out.append('</tbody></table></div></section><section class="section"><h2>Investigation details</h2>')
        for i,r in enumerate(reports):
            m,c = r['metadata'],r['correlation_context']
            out.append(f'<article id="case-{i}"><div class="case-head"><div><div class="eyebrow">INVESTIGATION</div><h3>{e(m["title"])}</h3><span class="small">{e(m["case_name"])}</span></div><div>{severity_tag(m["detection_severity"])}{status_tag(r["analysis_status"],ANALYSIS)}{status_tag(r["review_status"],REVIEW)}</div></div>')
            out.append(f'<div class="case-meta"><div class="mini"><span class="small">MITRE ATT&amp;CK</span><div>{mitre_tags(r)}</div></div><div class="mini"><span class="small">Source → Destination</span><strong>{e(m.get("source_ip"))} → {e(m.get("destination_ip"))}</strong></div><div class="mini"><span class="small">Detected (UTC)</span><strong>{e(short_time(m["detection_time_utc"]))}</strong></div><div class="mini"><span class="small">AI model</span><strong>{e(m.get("ai_model_returned"))}</strong></div></div>')
            if c.get('kind')=='possible_reconnaissance':
                ms=c.get('members',[])
                nodes=[f'<span class="node">{e(DETECTION_NAMES.get(x.get("alert_name"),x.get("alert_name")))}</span>' for x in ms if isinstance(x,dict) and isinstance(x.get('alert_name'),str)] if isinstance(ms,list) else []
                out.append('<div class="inner"><h4>Correlated activity</h4><div class="correlation-flow">'+'<span class="arrow">→</span>'.join(nodes)+f'<span class="arrow">→</span><span class="node">One investigation</span></div><span class="small">Gap: {e(c.get("gap_seconds"))} s · Shared capture: {e(c.get("shared_capture"))} · Possible relationship, not proof of a common incident.</span></div>')
            out.append('<div class="split"><div class="inner"><h4>Detection summary · Python</h4><p>'+e(r.get('detection_summary'))+'</p></div><div class="inner action"><h4>AI Recommended Action</h4><p>'+e(r.get('ai_recommended_action') or 'No recommendation available.')+'</p><small>'+e('Analyst review required. No response is executed.')+'</small></div></div>')
            facts=r.get('observed_facts',{})
            fact_tiles=[]
            for name,f in facts.items():
                if not isinstance(f,dict): continue
                keys = [('unique_ports','Distinct ports'),('syn_count','Initial SYNs'),('completed_exchanges','HTTP exchanges'),('unique_paths','Distinct paths'),('error_paths','Error paths'),('failed_authentications','Failed logins'),('distinct_users','Distinct users'),('echo_request_count','Echo requests'),('unique_404_paths','Distinct 404 paths'),('responses_404','404 responses'),('original_evidence_records','Evidence records')]
                for key,label in keys:
                    if key in f:
                        fact_tiles.append(f'<div class="mini"><span class="small">{e(name)} · {e(label)}</span><strong>{e(f[key])}</strong></div>')
            if fact_tiles:
                out.append('<div class="case-meta">'+''.join(fact_tiles)+'</div>')
            out.append(evidence_handling(r))
            out.append('<details><summary>Technical identifiers and status codes</summary><pre>'+pretty({'metadata':m,'analysis_status':r['analysis_status'],'review_status':r['review_status'],'ai_input_scope':r.get('ai_input_scope')})+'</pre></details>')
            for title,key in [('Observed facts and evidence counts','observed_facts'),('Original measurements','original_measurements'),('Correlation members','correlation_context'),('MITRE mapping details','mitre_attack_by_detection'),('Python context and limitations','python_context'),('Input integrity details','input_integrity_issues'),('Evidence handling details','evidence_notices')]:
                out.append('<details><summary>'+title+'</summary><pre>'+pretty(r.get(key))+'</pre></details>')
            out.append('<p class="small">Original evidence: <code>case_original.json</code> in the case folder.</p><p><a href="#cases">Back to Security Cases</a> · <a href="#inventory-top">Back to top</a></p></article>')
        out.append('</section>')
    out.append('<footer>AI-Assisted Network SOC MiniLab · Dashboard v0.3.0 · Experimental lab thresholds, not production baselines.</footer></main></body></html>')
    return ''.join(out)


def generate(state, output):
    state, output = state.resolve(), output.resolve()
    if output.suffix.lower() != '.html' or output.is_relative_to(state):
        raise ValueError('Output must be an HTML file outside the pipeline state directory.')
    reports, warnings = load_reports(state)
    page = render(reports, warnings)
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n', dir=output.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(page)
        os.replace(tmp, output)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()
    return len(reports), len(warnings)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    try:
        n, w = generate(a.state, a.output)
    except (OSError, ValueError) as exc:
        p.exit(1, f'Dashboard error: {exc}\n')
    print(f'Dashboard generated | Cases: {n} | Read warnings: {w}')
    print(a.output.resolve())
    return 2 if w else 0


if __name__ == '__main__':
    raise SystemExit(main())
