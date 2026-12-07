# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Read password-authentication facts from OpenSSH server logs.

Legacy syslog uses configured year and zone. Current Ubuntu RFC 3339
records carry their own date, explicit offset and microseconds.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.common import InputError, positive_int


MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}
AUTH_FIELDS = (
    r"(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"
    r"(?P<action>Accepted|Failed) password for "
    r"(?:(?P<invalid>invalid user) )?(?P<user>\S+) from "
    r"(?P<source>\S+) port (?P<port>\d+) ssh2(?: \[preauth\])?\s*$"
)
AUTH_PATTERN = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+" + AUTH_FIELDS
)
ISO_AUTH_PATTERN = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))\s+" + AUTH_FIELDS
)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def normalization_settings(settings):
    """Return the declared assumptions and a zone object, or a clear error."""
    year = positive_int(settings.get("year"), "ssh_failed.year")
    if year > 9999:
        raise InputError("ssh_failed.year: anno fuori intervallo")
    zone_name = settings.get("timezone")
    if not isinstance(zone_name, str) or not zone_name.strip():
        raise InputError("ssh_failed.timezone: specificare esplicitamente un fuso, per esempio UTC")
    confirmed = settings.get("timezone_confirmed", False)
    if not isinstance(confirmed, bool):
        raise InputError("ssh_failed.timezone_confirmed: deve essere true o false")
    try:
        zone = timezone.utc if zone_name == "UTC" else ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        raise InputError(f"ssh_failed.timezone: fuso non disponibile o non valido: {zone_name!r}") from None
    assumptions = {
        "year": year, "timezone": zone_name,
        "timezone_confirmed": confirmed,
        "year_source": "configuration", "timezone_source": "configuration",
        "source_includes_year": False, "source_includes_timezone": False,
        "source_precision_seconds": 1, "single_year_only": True,
    }
    return assumptions, zone


def iso_normalization_settings(settings):
    """Keep legacy configuration as fallback metadata, not as the ISO time source."""
    assumptions, _ = normalization_settings(settings)
    assumptions.update(year_source="timestamp", timezone_source="timestamp_offset",
                       timezone_confirmed=True, source_includes_year=True,
                       source_includes_timezone=True, source_precision_seconds=0.000001,
                       single_year_only=False, configured_values_apply_to_legacy_only=True)
    return assumptions


def local_to_epoch(naive, zone):
    """Reject ambiguous/nonexistent DST wall times; retain exact whole seconds."""
    candidates = {}
    for fold in (0, 1):
        aware = naive.replace(tzinfo=zone, fold=fold)
        utc = aware.astimezone(timezone.utc)
        back = utc.astimezone(zone).replace(tzinfo=None)
        if back == naive:
            candidates[utc] = aware
    if not candidates:
        raise InputError(f"Orario locale inesistente per cambio dell'ora: {naive.isoformat()}")
    if len(candidates) > 1:
        raise InputError(f"Orario locale ambiguo per cambio dell'ora: {naive.isoformat()}")
    utc = next(iter(candidates))
    delta = utc - EPOCH
    return Decimal(delta.days * 86400 + delta.seconds)


def event_identity(event):
    """Deduplicate identical normalized records at their original precision."""
    return (
        event["host"], event["pid"], event["status"], event["user"],
        event["source"], event["source_port"], event["timestamp"],
        event.get("invalid_user", False),
    )


def load_ssh_events(path, settings):
    """Return normalized password events plus explicit ingestion diagnostics."""
    path = Path(path)
    assumptions, zone = normalization_settings(settings)
    try:
        data = path.read_bytes()
        lines = data.decode("utf-8-sig").splitlines()
    except (OSError, UnicodeError) as error:
        raise InputError(f"Impossibile leggere il log SSH {path}: {error}") from error
    digest = hashlib.sha256(data).hexdigest()
    diagnostics = {
        "file": path.name, "file_sha256": digest,
        "total_lines": len(lines), "authentication_records": 0,
        "accepted_records": 0, "failed_records": 0,
        "ignored_lines": 0, "duplicate_records": 0,
        "duplicate_lines": [], "out_of_order_records": 0,
        "normalization": assumptions.copy(), "warnings": [],
    }
    iso_assumptions = iso_normalization_settings(settings)
    events, seen = [], {}
    previous_local = None
    previous_timestamp = None
    formats = set()
    for number, raw in enumerate(lines, 1):
        match = AUTH_PATTERN.fullmatch(raw)
        iso = match is None
        if iso:
            match = ISO_AUTH_PATTERN.fullmatch(raw)
        if not match:
            if "Failed password" in raw or "Accepted password" in raw:
                raise InputError(f"{path.name}, riga {number}: record di autenticazione SSH non valido")
            diagnostics["ignored_lines"] += 1
            continue
        fields = match.groupdict()
        try:
            if iso:
                local = datetime.fromisoformat(fields["iso"].replace("Z", "+00:00"))
                delta = local.astimezone(timezone.utc) - EPOCH
                timestamp = Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / Decimal(1000000)
            else:
                month = MONTHS[fields["month"]]
                hour, minute, second = map(int, fields["clock"].split(":"))
                local = datetime(assumptions["year"], month, int(fields["day"]), hour, minute, second)
            source = str(ipaddress.ip_address(fields["source"]))
            port = int(fields["port"])
            pid = int(fields["pid"])
            if not 1 <= port <= 65535 or pid < 1:
                raise ValueError("porta o PID non valido")
        except (KeyError, ValueError, OverflowError) as error:
            raise InputError(f"{path.name}, riga {number}: dati SSH non validi: {error}") from error
        if not iso and previous_local is not None:
            if previous_local.month == 12 and local.month == 1:
                raise InputError(
                    f"{path.name}, riga {number}: passaggio dicembre-gennaio; "
                    "separare il log per anno e configurare l'anno di ciascuna parte"
                )
        if not iso:
            previous_local = local
            try:
                timestamp = local_to_epoch(local, zone)
            except InputError as error:
                raise InputError(f"{path.name}, riga {number}: {error}") from error
        if previous_timestamp is not None and timestamp < previous_timestamp:
            diagnostics["out_of_order_records"] += 1
        previous_timestamp = timestamp
        formats.add("iso" if iso else "legacy")
        event = {
            "timestamp": timestamp, "local_time": local.isoformat(),
            "status": "failed" if fields["action"] == "Failed" else "accepted",
            "source": source, "source_port": port, "user": fields["user"],
            "invalid_user": bool(fields["invalid"]), "host": fields["host"], "pid": pid,
            "file": path.name, "file_sha256": digest, "line": number, "raw": raw,
            "normalization": (iso_assumptions if iso else assumptions).copy(), "duplicate_lines": [],
        }
        identity = event_identity(event)
        if identity in seen:
            previous_event = seen[identity]
            previous_event["duplicate_lines"].append(number)
            diagnostics["duplicate_records"] += 1
            diagnostics["duplicate_lines"].append({"line": number, "first_line": previous_event["line"]})
            continue
        seen[identity] = event
        events.append(event)
        diagnostics["authentication_records"] += 1
        diagnostics[event["status"] + "_records"] += 1
    if formats == {"iso"}:
        diagnostics["normalization"] = iso_assumptions.copy()
    elif formats == {"iso", "legacy"}:
        diagnostics["normalization"] = {"legacy": assumptions.copy(), "iso": iso_assumptions.copy()}
    if ("legacy" in formats or not formats) and not assumptions["timezone_confirmed"]:
        diagnostics["warnings"].append(
            "Fuso del log SSH non confermato: gli orari UTC e i collegamenti ai PCAP sono provvisori."
        )
    if diagnostics["duplicate_records"]:
        diagnostics["warnings"].append(
            "Record identici alla precisione del formato conteggiati una volta: non è possibile "
            "distinguere copie duplicate da eventi reali perfettamente identici."
        )
    if not events:
        diagnostics["warnings"].append("Nessun record Accepted/Failed password riconosciuto nel log.")
    return events, diagnostics
