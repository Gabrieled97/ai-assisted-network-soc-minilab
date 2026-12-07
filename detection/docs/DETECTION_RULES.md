> **Component reference.** Run standalone commands from the relevant component directory. For the full integrated workflow, see the root installation and quickstart.

# Detection rule contract

This document specifies the implemented offline rules. They produce investigative findings, not assertions of malicious intent. The supplied profile is `config/lab.json`; its thresholds are experimental values for a small controlled dataset, not production defaults validated against an independent population.

## Common semantics

- Packet records are ordered by event timestamp and frame number. Source data is read-only.
- Network detections group by capture content SHA-256, source IP and destination IP. HTTP also groups by destination TCP port. Separate capture files are not treated as one continuous timeline.
- Windows use **`(t-W, t]`**. An event whose age is exactly `W` expires.
- A finding is emitted when the predicate becomes true. Further findings are suppressed while it remains true at successive eligible events. A false predicate or a fully idle gap of at least `W` rearms detection. This is threshold-crossing suppression, not incident deduplication.
- A finding contains the threshold-crossing snapshot. Counts are not final incident totals.
- Timestamps remain decimal values during analysis and retain their exact extracted values in evidence. No binary floating-point timestamp conversion is required for window arithmetic.
- Window PPS is `eligible_packet_count / W`. It is distinct from a burst rate calculated using the interval between first and last observed packets. Incomplete capture coverage is not proof of zero traffic outside the observed interval.
- The run report also includes peak trailing-window SYN/ICMP counts and PPS over each complete input capture and host pair. These descriptive metrics are separate from the threshold-crossing alert snapshot.
- Configuration must be valid and positive where applicable. Invalid input and unsupported scalar field multiplicity cause an explicit error; incomplete decoded HTTP pairs produce diagnostics. Encrypted and other unsupported protocols remain outside inspection, so absence of a rule alert does not assess their contents.

## Default rules

| Rule ID | Eligible observations | Default predicate | Window |
|---|---|---|---|
| `port_scan` | TCP packets with SYN=true, ACK=false, RST=false | At least 50 distinct destination ports for one source/destination pair | 1 second |
| `service_discovery` | Complete, consistently paired plaintext HTTP exchanges | At least 4 distinct request targets and at least 3 distinct targets having a 400–599 response | 1 second |
| `ssh_failed` | Server log records recording failed password authentication | At least 2 failures for the same server host and source IP | 60 seconds |
| `icmp_anomaly` | ICMPv4 Echo Request, type 8/code 0 | At least 6 requests for one source/destination pair | 1 second |
| `http_suspicious` | Complete, consistently paired plaintext HTTP exchanges | At least 5 distinct targets returning 404 and a 404-response ratio of at least 0.8 | 180 seconds |

The current rule severities are `medium`. Severity is an investigative label; it is not a calibrated probability, an impact measurement or a claim that compromise occurred.

The canonical CSV exporter uses `|` to represent repeated field occurrences. Ingestion rejects that delimiter in scalar fields rather than silently selecting one value; consequently, a literal `|` in an otherwise valid URI or User-Agent is also outside this deliberately strict format. TShark's exported string escaping is preserved. This is a documented input limitation, not evidence of malicious traffic.

## TCP and ICMP

Port scanning counts **distinct ports**, not packets. Repeated SYNs to an active destination port do not increase that port count; they do increase the observed SYN count and corresponding window PPS. Port multiplicity is maintained when individual repeated observations expire. The rule covers vertical initial-SYN scanning; slow, distributed and other scan techniques are outside its complete coverage.

ICMP counts only IPv4 Echo Requests. Echo Replies and unrelated ICMP messages are excluded. High request frequency can be authorized diagnostics. The rule does not establish packet loss, service unavailability or a successful denial-of-service attack.

## HTTP pairing and time

A final response must reference a known request through `http.request_in`. Capture identity, TCP stream, reversed source/destination addresses and reversed ports must agree. When the request supplies `http.response_in`, it must identify that response. A response cannot precede its request. One final response is counted per request; duplicates and 1xx responses are excluded with diagnostics.

Rules evaluate on final-response arrival. **Both request and response must lie inside the current window.** Slow and missing responses can prevent detection. The extraction/normalization contract is scalar: it is not a general parser for multiple HTTP messages in one frame, encrypted HTTPS, or multiplexed HTTP/2 and HTTP/3.

Request targets are counted verbatim, including query strings; method differences alone do not create another target. User-Agent is retained as evidence and is not a triggering requirement. Consequently, an absent or changed tool identifier does not disable these behavioral rules. Legitimate applications can still satisfy them.

For `http_suspicious`, the ratio is:

`matched exchanges returning 404 / all complete matched exchanges in the active window`.

The distinct-path condition counts only targets with a 404 response. Missing or mismatched exchanges are not included in the denominator. Coverage diagnostics must accompany interpretation of the ratio. Service discovery and HTTP enumeration are separate hypotheses with different predicates and timescales; their names do not imply universal coverage of those activities.

## SSH authentication and connection context

The SSH loader supports the supplied syslog-style OpenSSH `Accepted password` and `Failed password` records, including `invalid user` failures. It retains host, PID, user, source IP/port, original text and line reference. Malformed candidate authentication records cause a clear error; unrelated lines are counted as ignored.

Failure grouping spans usernames and source ports for the same host/source. A successful login does not erase previous failures. Identical records, including copies across files, are counted once. Because the input has one-second precision, genuinely distinct events with identical fields within the same second cannot be distinguished from duplicated records.

The year and timezone must be supplied explicitly. The lab profile uses year `2026`, timezone `UTC`, and **`timezone_confirmed: true`** for legacy timestamps. Legacy source lines contain neither year nor timezone. Supported explicit-offset ISO timestamps provide their own date and offset. A configuration flag is not proof of clock synchronization. Normalization assumptions are attached to findings and diagnostics. Ambiguous/nonexistent DST times are rejected; a detected December-to-January rollover requires separately configured single-year inputs.

Optional packet context matches source IP/port, configured server IP/port and compatible TCP-stream timing. It accounts for one-second log precision and a declared timing tolerance. Matching packets do not prove an authentication result. With an unconfirmed timezone, the correlation remains provisional. Full and subset PCAPs are alternate evidence views and never add authentication attempts.

Two password failures in this demonstration are sufficient to exercise the configured rule. They are not sufficient to prove a brute-force campaign.

## Evidence and validation boundary

Packet evidence identifies the original capture, its SHA-256 content identity, frame number and timestamp. HTTP evidence identifies both request and response. SSH evidence identifies the log, its SHA-256, original line and normalization assumptions. Filtered capture exports may renumber frames, so a frame number alone is not a durable identifier.

Automated tests check declared behavior, including positive and negative cases, exact temporal/threshold boundaries and incomplete or inconsistent evidence. Some fixtures are synthetic and others come from the supplied lab. Passing tests do not establish production detection accuracy, universal false-positive rates or completeness of network visibility. The separate TShark-to-report validation is summarized in [validation](../../docs/VALIDATION.md).

The separate local AI worker recommends investigative actions. No implemented rule requires an AI model, and its recommendations remain distinct from the measured evidence.
