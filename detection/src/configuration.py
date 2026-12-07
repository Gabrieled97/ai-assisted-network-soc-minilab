# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Read an explicit lab profile. Thresholds are experiments, not universal standards."""
import copy
import ipaddress
import json
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from src.common import InputError, decimal_value, positive_decimal, positive_int

DEFAULT = {
    "schema_version": "1.0", "profile": "lab_demonstration",
    "extraction": {"http_decode_ports": [8000], "tshark_timeout_seconds": 120},
    "port_scan": {"window_seconds": "1", "min_ports": 50},
    "service_discovery": {"window_seconds": "1", "min_paths": 4, "min_errors": 3},
    "ssh_failed": {"window_seconds": "60", "min_failures": 2, "year": 2026,
                   "timezone": "UTC", "timezone_confirmed": False,
                   "destination_ip": "192.168.1.20", "destination_port": 22},
    "icmp_anomaly": {"window_seconds": "1", "min_requests": 6},
    "http_suspicious": {"window_seconds": "180", "min_404_paths": 5, "min_404_ratio": "0.8"},
    "correlation_seconds": "30",
}


def load_config(path=None):
    if path is None:
        config = copy.deepcopy(DEFAULT)
    else:
        try:
            config = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise InputError(f"Configurazione non leggibile: {error}") from error
    if not isinstance(config, dict) or set(config) != set(DEFAULT):
        raise InputError("Configurazione: sezioni mancanti o sconosciute")
    if config["schema_version"] != "1.0" or not isinstance(config["profile"], str):
        raise InputError("Versione/profilo di configurazione non valido")
    for section, original in DEFAULT.items():
        if isinstance(original, dict):
            if not isinstance(config[section], dict) or set(config[section]) != set(original):
                raise InputError(f"Configurazione {section}: chiavi mancanti o sconosciute")
    for section in ["port_scan", "service_discovery", "ssh_failed", "icmp_anomaly", "http_suspicious"]:
        positive_decimal(config[section]["window_seconds"], section + ".window_seconds")
    for section, key in [("port_scan", "min_ports"), ("service_discovery", "min_paths"),
                         ("service_discovery", "min_errors"), ("ssh_failed", "min_failures"),
                         ("icmp_anomaly", "min_requests"), ("http_suspicious", "min_404_paths")]:
        positive_int(config[section][key], section + "." + key)
    ratio = decimal_value(config["http_suspicious"]["min_404_ratio"], "min_404_ratio")
    if not 0 < ratio <= 1:
        raise InputError("min_404_ratio deve essere maggiore di 0 e al massimo 1")
    positive_decimal(config["correlation_seconds"], "correlation_seconds")
    positive_int(config["extraction"]["tshark_timeout_seconds"], "tshark_timeout_seconds")
    ports = config["extraction"]["http_decode_ports"]
    if not isinstance(ports, list) or any(positive_int(p, "http_decode_ports") > 65535 for p in ports):
        raise InputError("http_decode_ports deve contenere porte valide")
    ssh = config["ssh_failed"]
    if not 1970 <= positive_int(ssh["year"], "ssh.year") <= 9998:
        raise InputError("ssh.year fuori intervallo")
    if not isinstance(ssh["timezone_confirmed"], bool):
        raise InputError("timezone_confirmed deve essere true o false")
    try:
        ZoneInfo(ssh["timezone"])
        ipaddress.ip_address(ssh["destination_ip"])
    except (ValueError, TypeError, ZoneInfoNotFoundError) as error:
        raise InputError(f"Configurazione SSH non valida: {error}") from error
    if positive_int(ssh["destination_port"], "ssh.destination_port") > 65535:
        raise InputError("Porta SSH fuori intervallo")
    return config
