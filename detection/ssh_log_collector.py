#!/usr/bin/env python3
# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Incremental, byte-preserving auth.log collection for the isolated SOC lab."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone

VERSION = "0.1.0"
MAX_READ = 1024 * 1024
ANCHOR_BYTES = 256
RESERVE = 128 * 1024 * 1024
DEFAULT_ROOT = Path(__file__).resolve().parent / "live" / "ssh_logs"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(stream):
    st = os.fstat(stream.fileno())
    return st.st_dev, st.st_ino


def anchor(stream, offset):
    start = max(0, offset - ANCHOR_BYTES)
    stream.seek(start)
    data = stream.read(offset - start)
    if len(data) != offset - start:
        raise RuntimeError("Source shortened while checking cursor; manual recovery required")
    return sha(data)


def cursor(stream, offset):
    dev, ino = identity(stream)
    return {"device": dev, "inode": ino, "offset": offset,
            "anchor_sha256": anchor(stream, offset)}


def atomic_write(path, data):
    """Publish a complete file and sync it before returning (local Linux FS)."""
    fd, temporary = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save(root, manifest):
    atomic_write(root / "ssh_manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))


def initial_offset(stream):
    """Skip existing complete lines, but retain an unfinished final line."""
    size = os.fstat(stream.fileno()).st_size
    start = max(0, size - MAX_READ)
    stream.seek(start)
    data = stream.read(size - start)
    if len(data) != size - start:
        raise RuntimeError("Source changed during initialization; retry")
    last = data.rfind(b"\n")
    if last < 0 and start:
        raise RuntimeError("Cannot establish initial line boundary")
    return start + last + 1 if last >= 0 else 0


def verify_cursor(stream, previous):
    offset = previous["offset"]
    if identity(stream) != (previous["device"], previous["inode"]):
        raise RuntimeError("Source inode changed unexpectedly")
    if os.fstat(stream.fileno()).st_size < offset or anchor(stream, offset) != previous["anchor_sha256"]:
        raise RuntimeError("Source truncated or rewritten; cursor preserved, manual recovery required")


def read_complete(stream, previous):
    verify_cursor(stream, previous)
    offset = previous["offset"]
    size = os.fstat(stream.fileno()).st_size
    count = min(MAX_READ, size - offset)
    stream.seek(offset)
    data = stream.read(count)
    if len(data) != count:
        raise RuntimeError("Source changed during read; retry")
    end = data.rfind(b"\n") + 1
    if count == MAX_READ and not end:
        raise RuntimeError("Log line exceeds the read limit; cursor preserved")
    verify_cursor(stream, previous)
    # Detect a rewrite of the bytes just read before committing evidence.
    stream.seek(offset)
    if stream.read(count) != data:
        raise RuntimeError("Source bytes changed during read; retry")
    return data[:end], size


def register(root, manifest, stream, data):
    previous = manifest["cursor"]
    start = previous["offset"]
    end = start + len(data)
    digest = sha(data)
    name = f"auth_{previous['device']}_{previous['inode']}_{start}_{end}_{digest}.log"
    target = root / name
    next_cursor = cursor(stream, end)
    if target.exists():
        if target.read_bytes() != data:
            raise RuntimeError(f"Existing evidence mismatch: {name}")
    else:
        if shutil.disk_usage(root).free < RESERVE + len(data):
            raise RuntimeError("Insufficient disk space; cursor preserved")
        atomic_write(target, data)
    manifest["chunks"].append({"file": name, "bytes": len(data), "lines": data.count(b"\n"),
                               "sha256": digest, "source_device": previous["device"],
                               "source_inode": previous["inode"], "start_offset": start,
                               "end_offset": end, "registered_utc": utc_now()})
    manifest["cursor"] = next_cursor
    manifest["updated_utc"] = utc_now()
    save(root, manifest)
    print(f"Registered: {name} | {len(data)} bytes | {data.count(bytes([10]))} lines", flush=True)


def poll(root, source, from_start=False):
    """One serialized poll; only manifest-committed chunks are authoritative."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / ".collector.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _poll(root, source, from_start)


def _poll(root, source, from_start):
    state = root / "ssh_manifest.json"
    with source.open("rb") as current:
        if not state.exists():
            offset = 0 if from_start else initial_offset(current)
            manifest = {"schema_version": "1.0", "collector_version": VERSION,
                        "source": str(source), "initialized_utc": utc_now(),
                        "initial_policy": "from_start" if from_start else "new_complete_lines",
                        "cursor": cursor(current, offset), "chunks": [], "rotations": []}
            save(root, manifest)
            print(f"Initialized: {source} | offset {offset} | {manifest['initial_policy']}", flush=True)
            if not from_start:
                return manifest
        else:
            manifest = json.loads(state.read_text(encoding="utf-8"))
            if manifest.get("schema_version") != "1.0" or manifest.get("source") != str(source):
                raise RuntimeError("Manifest schema or source mismatch; use the original state directory")
        previous = manifest["cursor"]
        expected = (previous["device"], previous["inode"])
        if identity(current) == expected:
            data, _ = read_complete(current, previous)
            if data:
                register(root, manifest, current, data)
            else:
                print(f"No new complete lines | offset {previous['offset']}", flush=True)
            return manifest
        # Support one ordinary rename/create rotation with a readable .1 file.
        rotated = source.with_name(source.name + ".1")
        try:
            old = rotated.open("rb")
        except OSError as error:
            raise RuntimeError("Previous log inode unavailable at .1; cursor preserved") from error
        with old:
            data, _ = read_complete(old, previous)
            if data:
                register(root, manifest, old, data)
                return manifest  # Drain the previous file before switching.
            if os.fstat(old.fileno()).st_size != previous["offset"]:
                raise RuntimeError("Previous log has an incomplete line; cursor preserved")
            manifest["rotations"].append({"previous_cursor": previous.copy(), "switched_utc": utc_now(),
                                          "new_device": identity(current)[0], "new_inode": identity(current)[1]})
            manifest["cursor"] = cursor(current, 0)
            manifest["updated_utc"] = utc_now()
            save(root, manifest)
            print("Rotation: previous log drained; new inode registered", flush=True)
            data, _ = read_complete(current, manifest["cursor"])
            if data:
                register(root, manifest, current, data)
            return manifest


def positive(value):
    value = int(value)
    if value < 1:
        raise argparse.ArgumentTypeError("Expected a positive integer")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--from-start", action="store_true", help="Read existing lines on first initialization only")
    parser.add_argument("--once", action="store_true", help="Run one poll and exit")
    parser.add_argument("--interval", type=positive, default=5, help="Polling interval in seconds")
    args = parser.parse_args(argv)
    try:
        while True:
            poll(args.root.expanduser().resolve(), args.source.expanduser().absolute(), args.from_start)
            if args.once:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("Collector stopped; last committed cursor retained", flush=True)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f"SSH collector error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
