# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""TShark extraction and strict CSV normalization; original captures are read-only."""
import csv
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone

from src.common import InputError, decimal_value, positive_int, read_csv_rows, sha256_file
from src.models import Packet

FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport", "tcp.flags.syn",
    "tcp.flags.ack", "tcp.flags.reset", "tcp.stream", "tcp.len", "icmp.type",
    "icmp.code", "http.request.method", "http.request.uri", "http.response.code",
    "http.user_agent", "http.request_in", "http.response_in",
]
REQUIRED = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst"]


def parse_flag(value, label):
    if value == "":
        return None
    if value.lower() in {"true", "1"}:
        return True
    if value.lower() in {"false", "0"}:
        return False
    raise InputError(f"{label}: flag non valido {value!r}; attesi True/False o 1/0")


def parse_int(value, label, minimum=0, maximum=None):
    if value == "":
        return None
    try:
        if not value.isascii() or not value.isdigit():
            raise ValueError
        number = int(value)
    except (ValueError, AttributeError):
        raise InputError(f"{label}: intero non valido {value!r}") from None
    if number < minimum or (maximum is not None and number > maximum):
        raise InputError(f"{label}: valore fuori intervallo {number}")
    return number


def _address(value, label):
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise InputError(f"{label}: indirizzo IP non valido {value!r}") from None


def load_packets_csv(path, capture=None, capture_sha256=None):
    """Support supplied legacy CSVs and the wider canonical extraction schema."""
    path = Path(path)
    rows = read_csv_rows(path, REQUIRED)
    if (capture is None) != (capture_sha256 is None):
        raise InputError("Specificare insieme identità e hash della cattura")
    if capture is None:
        # A filename alone cannot establish that a CSV came from a given PCAP.
        capture, capture_sha256 = path.name, sha256_file(path)
    packets, seen = [], set()
    for line, row in enumerate(rows, 2):
        label = f"{path.name}, riga {line}"
        # Multiple occurrences are exported explicitly, not silently truncated.
        if any("|" in value for value in row.values()):
            raise InputError(f"{label}: valori multipli/ambigui; questo schema richiede un solo valore per campo")
        get = lambda key: row.get(key, "")
        frame = parse_int(get("frame.number"), label + " frame.number", 1)
        if frame is None or frame in seen:
            raise InputError(f"{label}: numero frame assente o duplicato")
        seen.add(frame)
        timestamp = decimal_value(get("frame.time_epoch"), label + " timestamp")
        if timestamp < 0:
            raise InputError(f"{label}: timestamp negativo non supportato")
        if (get("ip.src") and get("ipv6.src")) or (get("ip.dst") and get("ipv6.dst")):
            raise InputError(f"{label}: livelli IP multipli non supportati")
        src = _address(get("ip.src") or get("ipv6.src"), label + " source")
        dst = _address(get("ip.dst") or get("ipv6.dst"), label + " destination")
        packet = Packet(
            capture=str(capture), capture_sha256=capture_sha256,
            frame=frame, timestamp=timestamp, src=src, dst=dst,
            src_port=parse_int(get("tcp.srcport"), label + " source port", maximum=65535),
            dst_port=parse_int(get("tcp.dstport"), label + " destination port", maximum=65535),
            tcp_stream=parse_int(get("tcp.stream"), label + " stream"),
            syn=parse_flag(get("tcp.flags.syn"), label + " SYN"),
            ack=parse_flag(get("tcp.flags.ack"), label + " ACK"),
            rst=parse_flag(get("tcp.flags.reset"), label + " RST"),
            icmp_type=parse_int(get("icmp.type"), label + " ICMP type", maximum=255),
            icmp_code=parse_int(get("icmp.code"), label + " ICMP code", maximum=255),
            http_method=get("http.request.method"), http_uri=get("http.request.uri"),
            http_status=parse_int(get("http.response.code"), label + " HTTP status", 100, 599),
            user_agent=get("http.user_agent"),
            request_in=parse_int(get("http.request_in"), label + " request reference", 1),
            response_in=parse_int(get("http.response_in"), label + " response reference", 1),
            frame_length=parse_int(get("frame.len"), label + " frame length"),
            tcp_length=parse_int(get("tcp.len"), label + " TCP length"),
        )
        tcp_present = any(value is not None for value in (packet.syn, packet.src_port, packet.dst_port))
        if tcp_present and (not src or not dst or packet.src_port is None or packet.dst_port is None):
            raise InputError(f"{label}: metadati TCP incompleti")
        if (packet.syn is not None or packet.ack is not None or packet.rst is not None) and any(
                value is None for value in (packet.syn, packet.ack, packet.rst)):
            raise InputError(f"{label}: flag TCP incompleti")
        packets.append(packet)
    return packets


def tshark_version(executable="tshark"):
    if shutil.which(executable) is None:
        raise InputError("TShark non trovato. I test Python sono disponibili; l'estrazione richiede TShark.")
    try:
        result = subprocess.run([executable, "--version"], capture_output=True,
                                text=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InputError(f"Impossibile avviare TShark: {error}") from error
    if result.returncode:
        raise InputError(result.stderr.strip() or "TShark --version non riuscito")
    return next((line for line in result.stdout.splitlines() if "TShark" in line), result.stdout.strip())


def build_tshark_command(path, executable="tshark", http_ports=(8000,)):
    command = [executable, "-2", "-n", "-r", str(Path(path).resolve()),
               "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "http.desegment_body:TRUE",
               "-T", "fields", "-E", "header=y", "-E", "separator=,",
               "-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=|",
               "-E", "escape=y"]
    for port in http_ports:
        number = positive_int(port, "http_decode_ports")
        if number > 65535:
            raise InputError("http_decode_ports: porta maggiore di 65535")
        command.extend(["-d", f"tcp.port=={number},http"])
    for field in FIELDS:
        command.extend(["-e", field])
    return command


def extract_capture(source, destination, executable="tshark", http_ports=(8000,), timeout=120):
    source, destination = Path(source), Path(destination)
    timeout = positive_int(timeout, "tshark_timeout_seconds")
    if source.resolve() == destination.resolve():
        raise InputError("Il file di output deve essere diverso dalla cattura originale")
    if not source.is_file():
        raise InputError(f"Cattura assente: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    command = build_tshark_command(source, executable, http_ports)
    before_hash = sha256_file(source)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, suffix=".tmp", delete=False) as output:
            temporary = Path(output.name)
            result = subprocess.run(command, stdout=output, stderr=subprocess.PIPE,
                                    check=False, timeout=timeout)
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        if result.returncode:
            raise InputError(f"TShark non ha estratto {source.name}: {stderr}")
        rows = read_csv_rows(temporary, FIELDS)
        # Validate before installing output. A failed run never becomes an empty CSV success.
        load_packets_csv(temporary, source.name, before_hash)
        if sha256_file(source) != before_hash:
            raise InputError(f"La cattura {source.name} è cambiata durante la lettura")
        os.replace(temporary, destination)
        temporary = None
        return {"capture": source.name, "capture_sha256": before_hash,
                "csv": destination.name, "csv_sha256": sha256_file(destination),
                "packet_rows": len(rows), "tshark_stderr": stderr,
                "options": command[1:3] + ["-r", "${RAW_DIR}/" + source.name] + command[5:]}
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InputError(f"Estrazione fallita per {source.name}: {error}") from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def extract_dataset(raw_dir, processed_dir, settings, executable="tshark"):
    raw_dir, processed_dir = Path(raw_dir), Path(processed_dir)
    captures = sorted([*raw_dir.glob("*.pcapng"), *raw_dir.glob("*.pcap")])
    if not captures:
        raise InputError(f"Nessuna cattura .pcapng/.pcap in {raw_dir}")
    if len({path.stem for path in captures}) != len(captures):
        raise InputError("Due catture hanno lo stesso nome base; rinominarne una copia prima dell'estrazione")
    version = tshark_version(executable)
    processed_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = processed_dir / "manifest.json"
    # Removing the old completion marker prevents use of a partially updated dataset.
    manifest_path.unlink(missing_ok=True)
    entries = []
    for capture in captures:
        entries.append(extract_capture(
            capture, processed_dir / (capture.stem + ".csv"), executable,
            settings["http_decode_ports"], settings["tshark_timeout_seconds"]))
    logs = [{"file": path.name, "sha256": sha256_file(path)}
            for path in sorted({*raw_dir.glob("*.txt"), *raw_dir.glob("*.log")}) if path.is_file()]
    manifest = {"schema_version": "1.0", "producer": "tshark",
                "tshark_version": version, "fields": FIELDS,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "captures": entries, "logs": logs}
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def _safe_child(directory, name):
    if not isinstance(name, str) or Path(name).name != name or name in {"", ".", ".."}:
        raise InputError("Nome non valido nel manifest")
    return Path(directory) / name


def load_dataset(raw_dir, processed_dir):
    raw_dir, processed_dir = Path(raw_dir), Path(processed_dir)
    try:
        manifest = json.loads((processed_dir / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise InputError("Manifest di estrazione assente/non valido. Eseguire prima 'extract' o 'run'.") from error
    if not isinstance(manifest, dict):
        raise InputError("Il manifest deve essere un oggetto JSON")
    if manifest.get("producer") != "tshark" or manifest.get("schema_version") != "1.0":
        raise InputError("Schema/provenienza dell'estrazione non supportati")
    if not isinstance(manifest.get("captures"), list) or not isinstance(manifest.get("logs"), list):
        raise InputError("Elenchi catture/log del manifest non validi")
    for entry in manifest["captures"]:
        required = {"capture", "capture_sha256", "csv", "csv_sha256", "packet_rows"}
        if not isinstance(entry, dict) or not required <= set(entry):
            raise InputError("Voce cattura incompleta nel manifest")
        if type(entry["packet_rows"]) is not int or entry["packet_rows"] < 0:
            raise InputError("Numero righe non valido nel manifest")
    for entry in manifest["logs"]:
        if not isinstance(entry, dict) or not {"file", "sha256"} <= set(entry):
            raise InputError("Voce log incompleta nel manifest")
    packets, seen, skipped = [], set(), []
    for entry in manifest.get("captures", []):
        source = _safe_child(raw_dir, entry["capture"])
        csv_path = _safe_child(processed_dir, entry["csv"])
        if not source.is_file() or not csv_path.is_file():
            raise InputError(f"File sorgente o CSV assente per {entry['capture']}")
        if sha256_file(source) != entry["capture_sha256"] or sha256_file(csv_path) != entry["csv_sha256"]:
            raise InputError(f"I dati di {entry['capture']} sono cambiati: ripetere l'estrazione")
        if entry["capture_sha256"] in seen:
            skipped.append(entry["capture"])
            continue
        seen.add(entry["capture_sha256"])
        read_csv_rows(csv_path, FIELDS)
        loaded = load_packets_csv(csv_path, entry["capture"], entry["capture_sha256"])
        if len(loaded) != entry["packet_rows"]:
            raise InputError(f"Numero righe incoerente per {entry['capture']}")
        packets.extend(loaded)
    if not manifest.get("captures"):
        raise InputError("Manifest senza catture")
    for log in manifest.get("logs", []):
        log_path = _safe_child(raw_dir, log["file"])
        if not log_path.is_file():
            raise InputError(f"Log assente: {log['file']}")
        if sha256_file(log_path) != log["sha256"]:
            raise InputError(f"Log modificato dopo l'estrazione: {log['file']}")
    return packets, manifest, {"identical_captures_skipped": skipped}
