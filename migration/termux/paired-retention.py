#!/usr/bin/env python3
"""Read-only V12 retention planner; never deletes or moves a backup.

Signed independent restore attestations are required even to nominate a
retirement candidate. A signature authenticates an attestation, not the
underlying recovery result. Production receipt issuer/restore runner is a
separate gate. No self-issued receipts or production key setup here.
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_transfer", Path(__file__).with_name("paired-transfer.py"))
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)

CHECKS = (
    "off_device_ciphertext_durable",
    "trusted_pair_digests",
    "native_database_restore",
    "deployment_identity_and_grants",
    "vault_restore_and_authentication",
    "expected_inventory_equality",
    "authorization_and_reveal",
    "independent_key_custody",
)
SCHEMA = "chezhi.pair.restore-attestation.v1"
FRESH_DAYS = 30

def require(ok):
    transfer.require(ok)

def read_private(path, limit):
    with transfer.input_file(path, limit) as (stream, size):
        raw = transfer.exact(stream, size)
        require(not stream.read(1))
        return raw

@contextlib.contextmanager
def backup_lock(root):
    transfer.private_dir(root)
    fd = os.open(root / ".daily.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def utc(value):
    require(isinstance(value, str) and value.endswith("Z"))
    parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    require(parsed.utcoffset() == dt.timedelta(0))
    return parsed

def stamp(pair_id):
    require(transfer.ID.fullmatch(pair_id))
    return dt.datetime.strptime(pair_id[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)

def inspect_pair(root, pair_id, now, database):
    start = stamp(pair_id)
    require(start.date() <= now.date() and start <= now + dt.timedelta(minutes=5))
    pair = root / pair_id
    transfer.private_dir(pair)
    require({p.name for p in pair.iterdir()} == set(transfer.LIMITS) | {"manifest.json"})
    raw = read_private(pair / "manifest.json", 8192)
    manifest_hash = transfer.sha(raw)
    meta = transfer.manifest(raw, pair_id, manifest_hash)
    completed = utc(meta["created_utc"])
    require(meta["database"] == database and start <= completed <= now + dt.timedelta(minutes=5))
    for row in meta["files"]:
        with transfer.input_file(pair / row["name"], transfer.LIMITS[row["name"]]) as (stream, size):
            require(size == row["bytes"] and transfer.hash_stream(stream) == row["sha256"])
    return {"id": pair_id, "start": start, "completed": completed, "manifest_sha256": manifest_hash}

def run_openssl(args):
    return subprocess.run(["openssl", *args], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=10, check=True).stdout

class ReceiptVerifier:
    def __init__(self, receipt_root, key, expected_key_sha256):
        transfer.private_dir(receipt_root)
        transfer.private_dir(key.parent)
        transfer.digest_ok(expected_key_sha256)
        raw = read_private(key, 4096)
        require(transfer.sha(raw) == expected_key_sha256)
        self.root = receipt_root
        self.key = raw
        with tempfile.TemporaryDirectory(prefix="pair-receipt-") as tmp:
            path = Path(tmp) / "pub"
            path.write_bytes(raw)
            der = run_openssl(["pkey", "-pubin", "-in", str(path), "-outform", "DER"])
        require(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")))

    def verify(self, pair, database, now):
        pair_id = pair["id"]
        path = self.root / (pair_id + ".json")
        sig_path = self.root / (pair_id + ".sig")
        exists = os.path.lexists(path), os.path.lexists(sig_path)
        if exists == (False, False):
            return "missing"
        require(all(exists))
        raw = read_private(path, 8192)
        sig = read_private(sig_path, 64)
        require(len(sig) == 64)
        # Verify copied bytes, never mutable originals or a supplied public key
        # from the receipt. OpenSSL must actually validate Ed25519.
        with tempfile.TemporaryDirectory(prefix="pair-receipt-") as tmp:
            base = Path(tmp)
            for name, data in (("pub", self.key), ("receipt", raw), ("sig", sig)):
                (base / name).write_bytes(data)
            run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(base / "pub"),
                         "-rawin", "-in", str(base / "receipt"), "-sigfile", str(base / "sig")])
        m = json.loads(raw, object_pairs_hook=transfer.unique_object)
        require(isinstance(m, dict) and set(m) == {
            "schema", "pair_id", "database", "manifest_sha256", "ciphertext_sha256",
            "evidence_sha256", "verified_at", "postgres_major", "restore_commit", "checks",
        })
        require(m["schema"] == SCHEMA and m["pair_id"] == pair_id and
                m["database"] == database and m["manifest_sha256"] == pair["manifest_sha256"])
        for name in ("manifest_sha256", "ciphertext_sha256", "evidence_sha256"):
            transfer.digest_ok(m[name])
        require(type(m["postgres_major"]) is int and m["postgres_major"] == 18)
        require(isinstance(m["restore_commit"], str) and re.fullmatch(r"[0-9a-f]{40}", m["restore_commit"]))
        require(m["checks"] == list(CHECKS))
        verified = utc(m["verified_at"])
        require(pair["completed"] <= verified <= now + dt.timedelta(minutes=5))
        if now - verified > dt.timedelta(days=FRESH_DAYS):
            return "stale"
        return "attested"

def plan(root, verifier, database, now):
    require(isinstance(database, str) and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", database))
    require(now.tzinfo is not None and now.utcoffset() == dt.timedelta(0))
    with backup_lock(root):
        return plan_locked(root, verifier, database, now)

def plan_locked(root, verifier, database, now):
    # Caller must hold backup_lock(root) for the whole plan and any action.
    require(isinstance(database, str) and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", database))
    require(now.tzinfo is not None and now.utcoffset() == dt.timedelta(0))
    pairs = []
    days = set()
    for entry in sorted(root.iterdir(), reverse=True):
        if entry.name == ".daily.lock":
            continue
        pair = inspect_pair(root, entry.name, now, database)
        require(pair["start"].date() not in days)
        days.add(pair["start"].date())
        pairs.append(pair)
        require(len(pairs) <= 35)
    # No orphan/partial or unrelated receipts silently accepted.
    known = {p["id"] for p in pairs}
    require(len(list(verifier.root.iterdir())) <= 70)
    for entry in verifier.root.iterdir():
        require(entry.suffix in (".json", ".sig") and entry.stem in known)
    for pair in pairs:
        pair["receipt"] = verifier.verify(pair, database, now)

    protected = {p["id"] for p in pairs[:2]}
    weeks = set()
    for pair in pairs:
        age = (now.date() - pair["start"].date()).days
        if age < 7:
            protected.add(pair["id"])
        elif age < 35:
            bucket = (age - 7) // 7
            if bucket not in weeks:
                weeks.add(bucket)
                protected.add(pair["id"])
    # Preserve newest independently attested local restore point, even
    # when outside every calendar bucket. Missing receipts never prune.
    anchor = next((p["id"] for p in pairs if p["receipt"] == "attested"), None)
    if anchor:
        protected.add(anchor)

    rows = []
    for pair in pairs:
        age = (now.date() - pair["start"].date()).days
        if pair["id"] in protected:
            action = "KEEP_POLICY"
        elif pair["receipt"] != "attested":
            action = "KEEP_UNVERIFIED"
        else:
            action = "REVIEW_RETIREMENT"
        rows.append({"id": pair["id"], "age_days": age, "receipt": pair["receipt"], "action": action})
    return {
        "schema": "chezhi.pair.retention-plan.v1",
        "mode": "read_only",
        "deletion_authorized": False,
        "daily_days": 7,
        "weekly_buckets": 4,
        "receipt_max_age_days": FRESH_DAYS,
        "count": len(rows),
        "review_count": sum(r["action"] == "REVIEW_RETIREMENT" for r in rows),
        "pairs": rows,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("receipt_root", type=Path)
    parser.add_argument("receipt_public_key", type=Path)
    parser.add_argument("trusted_public_key_sha256")
    parser.add_argument("database")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, transfer.alarm_handler)
    signal.alarm(600)
    try:
        verifier = ReceiptVerifier(args.receipt_root, args.receipt_public_key, args.trusted_public_key_sha256)
        result = plan(args.root, verifier, args.database, dt.datetime.now(dt.timezone.utc))
        print(json.dumps(result, separators=(",", ":")))
    except (transfer.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_RETENTION_HOLD: preserve all backups; inspect local inventory and independent receipts", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
