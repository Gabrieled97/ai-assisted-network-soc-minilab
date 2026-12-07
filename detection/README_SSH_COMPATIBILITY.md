# SSH log compatibility

The Detection Engine supports legacy syslog records and the observed Ubuntu RFC 3339/ISO 8601 timestamp format with six fractional digits and an explicit numeric offset or Z. Malformed supported password authentication records fail explicitly.

The parser preserves exact original lines, SHA-256 references and microsecond timestamps using Decimal arithmetic. Explicit-offset records use their source date and offset rather than the configured legacy year and zone. An explicit offset does not prove that the system clock is synchronized to NTP. Mixed-format findings preserve per-evidence normalization metadata. Encrypted SSH packet context cannot establish authentication outcomes.

The configured SSH destination remains an assumption, not a destination address extracted from auth.log. Keep the lab isolated; host-only administrative connections may also appear in logs. See [detection rules](docs/DETECTION_RULES.md) and [SSH temporal selection](README_SSH_TEMPORAL_WINDOW.md).

From `detection/`, run `python3 -B -m unittest tests.test_ssh_iso -v` to exercise ISO parsing and normalization tests.
