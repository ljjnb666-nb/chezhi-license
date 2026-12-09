#!/usr/bin/env python3
"""Publish a redacted, independently timestamped V12 backup observation.

Run locally, never from HTTP. No database connection, restore, sync, signing,
retirement or purge. Use a separately configured periodic job; a missing,
failed or stale sample must never look healthy.
"""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_retention", Path(__file__).with_name("paired-retention.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
t = r.transfer
require = t.require
SCHEMA = "chezhi.pair.ops.v1"

def stamp(value):
    return value.isoformat().replace("+00:00", "Z")

def observe(root, database, now, verifier=None):
    require(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", database))
    data = {"schema": SCHEMA, "sampled_at": stamp(now), "state": "hold"}
    try:
        t.private_dir(root)
        with r.backup_lock(root):
            pairs = []
            days = set()
            total = 0
            for entry in sorted(root.iterdir(), reverse=True):
                if entry.name == ".daily.lock":
                    continue
                pair = r.inspect_pair(root, entry.name, now, database)
                require(pair["start"].date() not in days)
                days.add(pair["start"].date())
                raw = r.read_private(entry / "manifest.json", 8192)
                meta = t.manifest(raw, entry.name, pair["manifest_sha256"])
                total += sum(x["bytes"] for x in meta["files"])
                pairs.append(pair)
                require(len(pairs) <= 35)
            disk = os.statvfs(root)
            result = {"schema": SCHEMA, "sampled_at": stamp(now), "state": "verified" if pairs else "empty",
                      "count": len(pairs), "logical_bytes": total,
                      "free_bytes": disk.f_bavail * disk.f_frsize,
                      "capacity_bytes": disk.f_blocks * disk.f_frsize,
                      "latest_at": stamp(pairs[0]["completed"]) if pairs else None,
                      "receipt_state": "unconfigured",
                      "attested": None, "stale": None, "missing": None, "retirement_review": None}
            if verifier is not None:
                plan = r.plan_locked(root, verifier, database, now)
                rows = plan["pairs"]
                require(len(rows) == len(pairs))
                result.update(receipt_state="verified",
                              attested=sum(x["receipt"]=="attested" for x in rows),
                              stale=sum(x["receipt"]=="stale" for x in rows),
                              missing=sum(x["receipt"]=="missing" for x in rows),
                              retirement_review=plan["review_count"])
            return result
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return data

def publish(output, data):
    t.private_dir(output.parent)
    require(output.name == "paired-status.json")
    if os.path.lexists(output):
        r.read_private(output, 8192)
    with tempfile.TemporaryDirectory(prefix=".paired-status-", dir=output.parent) as tmp:
        staged = Path(tmp) / "status"
        with t.output_file(staged) as dst:
            dst.write(json.dumps(data, separators=(",", ":"), allow_nan=False).encode())
        os.replace(staged, output)
        t.sync_dir(output.parent)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("database")
    parser.add_argument("output", type=Path)
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--public-sha256")
    a = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, t.alarm_handler)
    signal.alarm(600)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        require(a.output.parent.resolve() != a.root.resolve() and
                not a.output.parent.resolve().is_relative_to(a.root.resolve()))
        options = (a.receipts, a.public_key, a.public_sha256)
        require(all(options) or not any(options))
        verifier = r.ReceiptVerifier(*options) if all(options) else None
        result = observe(a.root, a.database, now, verifier)
        publish(a.output, result)
        return 1 if result["state"] == "hold" else 0
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        # A failed publisher must not fabricate a successful observation.
        # Old observations expire on the independent timestamp.
        print("PAIR_STATUS_HOLD", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    raise SystemExit(main())
