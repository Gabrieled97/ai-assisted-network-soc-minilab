# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Shared validation. Invalid input must not look like clean traffic."""
import csv
import hashlib
from decimal import Decimal, InvalidOperation
from pathlib import Path


class InputError(ValueError):
    pass


def decimal_value(value, label="value"):
    try:
        if isinstance(value, bool):
            raise ValueError
        result = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        raise InputError(f"{label}: numero decimale non valido: {value!r}") from None
    if not result.is_finite():
        raise InputError(f"{label}: deve essere finito")
    return result


def positive_decimal(value, label="window_seconds"):
    result = decimal_value(value, label)
    if result <= 0:
        raise InputError(f"{label}: deve essere maggiore di zero")
    return result


def positive_int(value, label="threshold"):
    if isinstance(value, bool):
        raise InputError(f"{label}: serve un intero positivo")
    try:
        result = int(value)
    except (ValueError, TypeError, OverflowError):
        raise InputError(f"{label}: serve un intero positivo") from None
    if result < 1 or str(result) != str(value):
        raise InputError(f"{label}: serve un intero positivo")
    return result


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_csv_rows(path, required):
    """Read a quoted CSV, reject ragged rows and duplicate column names."""
    try:
        with Path(path).open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, strict=True)
            header = reader.fieldnames
            if not header or len(header) != len(set(header)):
                raise InputError(f"{path}: intestazione CSV assente o duplicata")
            missing = set(required) - set(header)
            if missing:
                raise InputError(f"{path}: colonne mancanti: {', '.join(sorted(missing))}")
            rows = []
            for number, row in enumerate(reader, 2):
                if None in row or any(value is None for value in row.values()):
                    raise InputError(f"{path}, riga {number}: numero di colonne non valido")
                rows.append(row)
            return rows
    except (OSError, UnicodeError, csv.Error) as error:
        raise InputError(f"Impossibile leggere {path}: {error}") from error
