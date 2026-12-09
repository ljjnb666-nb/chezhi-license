#!/usr/bin/env python3
"""Explicit, reversible backup retirement; never erase a database or vault.

A pinned manifest and independently signed, fresh restore attestation are
necessary but not sufficient: recompute the complete retention plan under
the daily lock before moving one eligible pair. Same-filesystem quarantine
preserves all bytes and evidence. Resume interrupted metadata handoff by
rechecking the exact pair and receipt. No scheduled execution or purge.
"""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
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
CONFIRM = "RETIRE_ONE_VERIFIED_PAIR"
SCHEMA = "chezhi.pair.retirement.v1"

def independent_dirs(*paths):
    for path in paths:
        t.private_dir(path)
    resolved = [p.resolve() for p in paths]
    require(len(set(resolved)) == len(resolved))
    for a in resolved:
        for b in resolved:
            if a != b:
                require(a not in b.parents)

def canonical_record(pair_id, database, manifest, receipt_raw, sig):
    return json.dumps({"schema": SCHEMA, "pair_id": pair_id, "database": database,
                       "manifest_sha256": manifest, "receipt_sha256": t.sha(receipt_raw),
                       "signature_sha256": t.sha(sig), "purge_authorized": False},
                      sort_keys=True, separators=(",", ":")).encode()

def receipt_bytes(folder, pair_id):
    raw = r.read_private(folder / (pair_id + ".json"), 8192)
    sig = r.read_private(folder / (pair_id + ".sig"), 64)
    require(len(sig) == 64)
    return raw, sig

def verify_candidate(root, verifier, database, now, pair_id, expected):
    plan = r.plan_locked(root, verifier, database, now)
    require(any(row["id"] == pair_id and row["action"] == "REVIEW_RETIREMENT"
                and row["receipt"] == "attested" for row in plan["pairs"]))
    pair = r.inspect_pair(root, pair_id, now, database)
    require(pair["manifest_sha256"] == expected)
    require(verifier.verify(pair, database, now) == "attested")
    return pair

def retire(root, receipts, quarantine, public_key, public_digest, database,
           pair_id, expected_manifest, confirm, now):
    require(confirm == CONFIRM and t.ID.fullmatch(pair_id))
    t.digest_ok(expected_manifest)
    independent_dirs(root, receipts, quarantine, public_key.parent)
    require(root.stat().st_dev == quarantine.stat().st_dev)
    verifier = r.ReceiptVerifier(receipts, public_key, public_digest)
    entry = quarantine / pair_id
    source = root / pair_id
    names = {pair_id + ".json", pair_id + ".sig", "retirement.json"}
    with r.backup_lock(root):
        # A different interrupted retirement must be resolved first; do not
        # allow orphan receipts to be silently ignored by the planner.
        require(len(list(quarantine.iterdir())) <= 35)
        for other in quarantine.iterdir():
            require(t.ID.fullmatch(other.name))
            t.private_dir(other)
            if other.name != pair_id:
                expected_names = {other.name, other.name + ".json", other.name + ".sig", "retirement.json"}
                require({p.name for p in other.iterdir()} == expected_names)
                require(not os.path.lexists(root / other.name))
                require(not os.path.lexists(receipts / (other.name + ".json")))
                require(not os.path.lexists(receipts / (other.name + ".sig")))
        if not os.path.lexists(entry):
            verify_candidate(root, verifier, database, now, pair_id, expected_manifest)
            raw, sig = receipt_bytes(receipts, pair_id)
            record = canonical_record(pair_id, database, expected_manifest, raw, sig)
            with tempfile.TemporaryDirectory(prefix=".retirement-", dir=quarantine) as tmp:
                stage = Path(tmp) / "entry"
                stage.mkdir(mode=0o700)
                for name, data in ((pair_id + ".json", raw), (pair_id + ".sig", sig), ("retirement.json", record)):
                    with t.output_file(stage / name) as dst:
                        dst.write(data)
                t.sync_dir(stage)
                t.publish_dir(stage, entry)
        t.private_dir(entry)
        present = {p.name for p in entry.iterdir()}
        require(present == names or present == names | {pair_id})
        raw, sig = receipt_bytes(entry, pair_id)
        require(r.read_private(entry / "retirement.json", 8192) ==
                canonical_record(pair_id, database, expected_manifest, raw, sig))
        archive_verifier = r.ReceiptVerifier(entry, public_key, public_digest)
        moved = entry / pair_id
        if os.path.lexists(source):
            require(not os.path.lexists(moved))
            # Recheck policy on every retry BEFORE the atomic move. A stale
            # or replaced receipt and a new protection window block retirement.
            pair = verify_candidate(root, verifier, database, now, pair_id, expected_manifest)
            require(receipt_bytes(receipts, pair_id) == (raw, sig))
            require(archive_verifier.verify(pair, database, now) == "attested")
            t.publish_dir(source, moved)
            t.sync_dir(root)
        else:
            require(os.path.lexists(moved))
        # Verify the complete relocated backup before touching only redundant
        # inbox metadata. An interruption after rename is recoverable.
        archived = r.inspect_pair(entry, pair_id, now, database)
        require(archived["manifest_sha256"] == expected_manifest)
        require(archive_verifier.verify(archived, database, now) == "attested")
        t.sync_dir(moved)
        t.sync_dir(entry)
        t.sync_dir(root)
        # Validate ALL remaining inbox copies before removing either. Never
        # remove the archive's receipt or any backup data. Crash between
        # these two metadata unlinks is intentionally idempotent.
        for suffix, expected in ((".json", raw), (".sig", sig)):
            original = receipts / (pair_id + suffix)
            if os.path.lexists(original):
                require(r.read_private(original, 8192 if suffix == ".json" else 64) == expected)
        for suffix in (".json", ".sig"):
            original = receipts / (pair_id + suffix)
            if os.path.lexists(original):
                original.unlink()
        t.sync_dir(receipts)
        t.sync_dir(quarantine)
        return {"schema": SCHEMA, "pair_id": pair_id, "status": "retired_preserved",
                "manifest_sha256": expected_manifest, "backup_erased": False, "purge_authorized": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "receipts", "quarantine", "public_key"):
        parser.add_argument(name, type=Path)
    for name in ("public_digest", "database", "pair_id", "expected_manifest", "confirm"):
        parser.add_argument(name)
    a = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, t.alarm_handler)
    signal.alarm(600)
    try:
        result = retire(a.root, a.receipts, a.quarantine, a.public_key, a.public_digest,
                        a.database, a.pair_id, a.expected_manifest, a.confirm, dt.datetime.now(dt.timezone.utc))
        print(json.dumps(result, separators=(",", ":")))
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_RETIREMENT_HOLD: preserve both roots and inspect interrupted handoff", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
