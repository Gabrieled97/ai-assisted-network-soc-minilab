# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Conservative ATT&CK candidate mappings for the lab's deterministic rules."""

# These describe compatible behavior, not a confirmed attack or adversary intent.
MAPPING = {
    "port_scan": ("T1046", "Network Service Discovery", "TA0007", "Discovery",
                  "Compatible with network service discovery in the lab context."),
    "service_discovery": ("T1046", "Network Service Discovery", "TA0007", "Discovery",
                          "HTTP service probing may be compatible with discovery; context matters."),
    "ssh_failed": ("T1110.001", "Password Guessing", "TA0006", "Credential Access",
                   "Repeated authentication failures may indicate guessing; they do not prove it."),
    "http_suspicious": ("T1595.003", "Wordlist Scanning", "TA0043", "Reconnaissance",
                        "Possible match only in a reconnaissance context; repeated 404s do not prove wordlist use."),
}


def attack_mapping(rule_id):
    if rule_id not in MAPPING:
        return {"framework": "MITRE ATT&CK Enterprise", "status": "not_mapped", "techniques": [],
                "note": "Observed behavior alone does not support a specific technique."}
    technique, name, tactic, tactic_name, note = MAPPING[rule_id]
    return {"framework": "MITRE ATT&CK Enterprise", "status": "candidate", "techniques": [
        {"technique_id": technique, "technique_name": name, "tactic_id": tactic,
         "tactic_name": tactic_name, "url": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"}],
        "note": note}
