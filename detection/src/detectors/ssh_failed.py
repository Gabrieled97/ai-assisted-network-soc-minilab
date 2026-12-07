# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Detect repeated SSH password failures from server logs, never from ciphertext."""
from collections import defaultdict, deque
from decimal import Decimal
import ipaddress

from src.common import InputError, decimal_value, positive_decimal, positive_int
from src.models import Finding, packet_evidence
from src.ssh_logs import event_identity, normalization_settings, iso_normalization_settings


def _log_evidence(event):
    return {
        "kind": "ssh_log", "file": event["file"],
        "file_sha256": event["file_sha256"], "line": event["line"],
        "raw": event["raw"], "timestamp_epoch": str(event["timestamp"]),
        "local_time": event["local_time"], "host": event["host"],
        "status": event["status"], "user": event["user"],
        "source": event["source"], "source_port": event["source_port"],
        "normalization": event["normalization"].copy(),
    }


def _session_index(packets, destination, destination_port):
    """Keep each capture/stream separate: filtered PCAPs can renumber frames."""
    sessions = defaultdict(dict)
    for packet in packets or ():
        if packet.tcp_stream is None:
            continue
        if packet.dst == destination and packet.dst_port == destination_port:
            endpoint = (packet.src, packet.src_port)
        elif packet.src == destination and packet.src_port == destination_port:
            endpoint = (packet.dst, packet.dst_port)
        else:
            continue
        identity = (packet.capture_sha256, packet.tcp_stream)
        session = sessions[endpoint].setdefault(identity, {})
        session[packet.frame] = packet
    return sessions


def _connection_evidence(events, sessions, tolerance):
    """Return endpoint/time-compatible stream endpoints as contextual evidence.

    These packets support the presence of a connection. They do not reveal
    whether an authentication attempt succeeded or failed.
    """
    matched = {}
    for event in events:
        precision = event["normalization"]["source_precision_seconds"]
        confirmed = event["normalization"]["timezone_confirmed"]
        for packets in sessions.get((event["source"], event["source_port"]), {}).values():
            ordered = sorted(packets.values(), key=lambda packet: (packet.timestamp, packet.frame))
            first, last = ordered[0], ordered[-1]
            # Account for the source timestamp's actual resolution.
            if not (first.timestamp - tolerance <= event["timestamp"] + Decimal(str(precision))
                    and event["timestamp"] <= last.timestamp + tolerance):
                continue
            for packet in (first, last):
                key = (packet.capture_sha256, packet.frame)
                if key not in matched:
                    item = packet_evidence(packet)
                    item["role"] = "matching_ssh_connection_context"
                    item["correlation_status"] = (
                        "candidate_endpoint_time_match" if confirmed else "provisional_time_zone"
                    )
                    item["log_timestamp_precision_seconds"] = precision
                    item["tolerance_seconds"] = str(tolerance)
                    item["authentication_result_visible"] = False
                    item["related_log_records"] = []
                    matched[key] = item
                if not confirmed:
                    matched[key]["correlation_status"] = "provisional_time_zone"
                matched[key]["log_timestamp_precision_seconds"] = max(
                    matched[key]["log_timestamp_precision_seconds"], precision)
                record = {"file_sha256": event["file_sha256"], "line": event["line"]}
                if record not in matched[key]["related_log_records"]:
                    matched[key]["related_log_records"].append(record)
    return [matched[key] for key in sorted(matched)]


def detect(events, settings, packets=None):
    """Group failures by server/source; successes do not erase prior failures."""
    window = positive_decimal(settings.get("window_seconds", "60"), "ssh_failed.window_seconds")
    minimum = positive_int(settings.get("min_failures", 2), "ssh_failed.min_failures")
    assumptions, _ = normalization_settings(settings)
    iso_assumptions = iso_normalization_settings(settings)
    try:
        destination = str(ipaddress.ip_address(settings["destination_ip"]))
    except (KeyError, ValueError, TypeError):
        raise InputError("ssh_failed.destination_ip: specificare l'IP del server presente nei log") from None
    destination_port = positive_int(settings.get("destination_port", 22), "ssh_failed.destination_port")
    if destination_port > 65535:
        raise InputError("ssh_failed.destination_port: porta fuori intervallo")
    tolerance = decimal_value(settings.get("correlation_tolerance_seconds", "1"), "ssh_failed.correlation_tolerance_seconds")
    if tolerance < 0:
        raise InputError("ssh_failed.correlation_tolerance_seconds: deve essere non negativo")

    groups, seen = defaultdict(list), set()
    for event in events:
        try:
            timestamp = decimal_value(event["timestamp"], "ssh_log.timestamp")
            if event["status"] not in ("accepted", "failed"):
                raise InputError("Stato del record SSH non valido")
            if event["normalization"] not in (assumptions, iso_assumptions):
                raise InputError("Le assunzioni temporali del log non coincidono con la configurazione")
            identity = event_identity(event)
            key = (event["host"], destination, event["source"])
        except (KeyError, TypeError) as error:
            raise InputError(f"Record SSH normalizzato incompleto: {error}") from error
        if identity in seen:
            continue
        seen.add(identity)
        groups[key].append(dict(event, timestamp=timestamp))

    sessions = _session_index(packets, destination, destination_port)
    findings = []
    for (host, server, source), group in sorted(groups.items()):
        group.sort(key=lambda event: (event["timestamp"], event["file_sha256"], event["line"]))
        active = deque()
        above = False
        previous_timestamp = None
        for event in group:
            timestamp = event["timestamp"]
            if previous_timestamp is not None and timestamp - previous_timestamp >= window:
                above = False
            previous_timestamp = timestamp
            while active and timestamp - active[0]["timestamp"] >= window:
                active.popleft()
            if event["status"] == "failed":
                active.append(event)
            reached = len(active) >= minimum
            if reached and not above:
                failures = list(active)
                context = _connection_evidence(
                    failures, sessions, tolerance
                )
                has_iso = any(item["normalization"] == iso_assumptions for item in failures)
                has_legacy = any(item["normalization"] == assumptions for item in failures)
                finding_assumptions = assumptions.copy() if has_legacy else iso_assumptions.copy()
                if has_iso and has_legacy:
                    finding_assumptions = {"legacy": assumptions.copy(), "iso": iso_assumptions.copy(),
                                           "timezone_confirmed": assumptions["timezone_confirmed"]}
                basis = ("mixed_ssh_log_time_sources" if has_iso and has_legacy else
                         "ssh_log_explicit_offset" if has_iso else "configured_ssh_log_timezone")
                limitations = [
                    "Ripetuti errori di password sono un segnale da investigare, non prova di brute force.",
                    "Record con gli stessi campi e timestamp alla precisione originale vengono conteggiati una volta.",
                    "I pacchetti SSH cifrati non mostrano l'esito dell'autenticazione.",
                ]
                if has_legacy:
                    limitations.append("Anno e fuso dei record syslog tradizionali sono forniti dalla configurazione.")
                if has_iso:
                    limitations.append("I record ISO 8601 includono data e offset; questo non prova la sincronizzazione NTP.")
                if has_legacy and not assumptions["timezone_confirmed"]:
                    limitations.append("Fuso non confermato: timestamp UTC e correlazioni con i PCAP sono provvisori.")
                findings.append(Finding(
                    rule_id="ssh_failed", source=source, destination=server,
                    destination_port=destination_port,
                    first_timestamp=failures[0]["timestamp"], alert_timestamp=timestamp,
                    window_seconds=window, severity="medium",
                    summary=f"{len(failures)} fallimenti di autenticazione SSH nei log del server {host}.",
                    observed={
                        "failed_authentications": len(failures),
                        "distinct_users": len({item["user"] for item in failures}),
                        "users": sorted({item["user"] for item in failures}),
                        "source_ports": sorted({item["source_port"] for item in failures}),
                        "duration_seconds": timestamp - failures[0]["timestamp"],
                        "failures_per_window_second": len(failures) / window,
                        "connection_context_frames": len(context), "server_host": host,
                    },
                    thresholds={"min_failures": minimum},
                    evidence=[_log_evidence(item) for item in failures] + context,
                    limitations=limitations,
                    time_basis=basis, assumptions=finding_assumptions,
                ))
            above = reached
    return findings
