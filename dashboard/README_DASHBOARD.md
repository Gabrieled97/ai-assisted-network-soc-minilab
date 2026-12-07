# SOC Dashboard v0.3.0

Offline static HTML dashboard for the AI-Assisted Network SOC MiniLab v1.0. Python standard library only. No server, JavaScript, network requests, or Ollama calls. Reads ready `cases/case-*/case_report.json` reports (schema 0.7) and writes a separate HTML report. It never writes to the pipeline state directory. Dynamic content is HTML-escaped. External URLs are displayed as text, not activated as links. Original evidence remains in `case_original.json`; the dashboard shows measurements, evidence counts and notices, not the complete raw evidence.

## Investigation views

- MITRE ATT&CK candidate counts, case inventory and detection/severity/AI validation bars.
- Correlation flow, deterministic measurements, evidence scope and expandable technical details.
- Data integrity and evidence notices distinguish reported issues from missing information.

## Run (Windows PowerShell)

From `dashboard/` in the repository:

```powershell
python -m unittest -v
python .\soc_dashboard.py --state "..\triage\pipeline_state" --output ".\soc_dashboard.html"
Start-Process .\soc_dashboard.html
```

Regenerate the HTML after new reports arrive. Exit status 0 means successful generation without read warnings; 2 means an HTML report was generated but some reports were skipped; 1 means generation failed. All paths are configurable. Output must be outside the pipeline state directory.

## Scope and limitations

- Counts refer to readable ready reports, not the whole acquisition pipeline. Detection members count memberships across cases, not globally unique alerts. ATT&CK counts refer to candidate technique/member pairs; a member may have multiple candidate techniques.
- Static HTML, no automatic refresh, worker acknowledgement or heartbeat. Empty does not establish safety.
- AI Validation Passed (`checks_passed`) indicates the implemented automatic checks passed; it is not a guarantee of factual correctness or malicious intent. AI output is untrusted; no actions or review-state changes are possible from this page.
- Awaiting Analyst Review (`pending_human_review`) means a human must evaluate the output. RECON identifiers refer to correlated possible reconnaissance cases, not proven incidents.
- MITRE candidate mappings are not confirmed attacks. Legacy mapping may be unavailable.
- Keep HTML local: it can contain IPs, usernames, paths and other lab evidence. Sanitize before publication.
- No changes to existing collectors, detection, correlation, model or triage worker.

## Verification

The offline dashboard suite contains 14 tests. The saved demo is an exported historical snapshot, not a complete evidence archive. See [validation](../docs/VALIDATION.md).
