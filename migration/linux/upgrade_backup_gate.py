#!/usr/bin/env python3
"""Read-only local maintenance pair gate; never authorizes restore or upgrade."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import time

from compose_plan import Hold, HEX, IDENTITY, canonical_path, require

spec = importlib.util.spec_from_file_location(
    "paired_transfer", Path(__file__).resolve().parents[1]/"termux"/"paired-transfer.py")
transfer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transfer)
MAX_AGE = 600


def private_dir(path, owner):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == owner and path.resolve() == path, "pair_private_directory")


def read_file(directory, name, owner, limit, *, payload=False):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_uid == owner and before.st_nlink == 1
                and 0 < before.st_size <= limit, "pair_file_contract")
        h = hashlib.sha256()
        count = 0
        raw = bytearray()
        while chunk := stream.read(1 << 20):
            count += len(chunk)
            require(count <= limit, "pair_file_size")
            h.update(chunk)
            if payload:
                raw.extend(chunk)
        after = os.fstat(stream.fileno())
        require(count == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
                and before.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after, os.stat(name, dir_fd=directory, follow_symlinks=False)),
                "pair_file_changed")
        return bytes(raw) if payload else (count, h.hexdigest())


def verify(root, pair_id, expected, binding, system_id, observed_system_id, frozen_at, now, owner=65535):
    """Trusted caller must independently establish quiescence, identity and capture digest."""
    require(isinstance(binding, tuple) and len(binding) == 3, "pair_binding")
    txn, deployment, manifest_sha = binding
    require(all(isinstance(x,str) for x in (*binding, expected, system_id, observed_system_id, pair_id))
            and IDENTITY.fullmatch(txn) and IDENTITY.fullmatch(deployment)
            and HEX.fullmatch(manifest_sha) and HEX.fullmatch(expected), "pair_binding")
    require(re.fullmatch(r"[0-9]{10,25}", system_id) and observed_system_id == system_id,
            "pair_database_identity")
    require(type(frozen_at) is int and type(now) is int and 0 <= now-frozen_at <= MAX_AGE,
            "pair_freeze_age")
    require(transfer.ID.fullmatch(pair_id) and pair_id.endswith("-"+txn[:16]), "pair_transaction_id")
    started = int(datetime.strptime(pair_id[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp())
    require(frozen_at <= started <= now, "pair_capture_stale_or_future")
    require(canonical_path(str(root)), "pair_absolute_root")
    private_dir(root, owner)
    require({p.name for p in root.iterdir()} == {pair_id}, "pair_root_inventory")
    pair = root/pair_id
    private_dir(pair, owner)
    directory = os.open(pair, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(os.path.samestat(os.fstat(directory), pair.lstat()), "pair_directory_changed")
        require(set(os.listdir(directory)) == {"manifest.json", *transfer.LIMITS}, "pair_inventory")
        raw = read_file(directory, "manifest.json", owner, 8192, payload=True)
        try:
            data = transfer.manifest(raw, pair_id, expected)
            created = datetime.fromisoformat(data["created_utc"].replace("Z","+00:00")).timestamp()
        except (transfer.Hold, ValueError, TypeError, KeyError, OverflowError):
            raise Hold("pair_manifest_invalid") from None
        require(data["database"] == "chezhi" and started <= created < now+1,
                "pair_manifest_database_or_time")
        for entry in data["files"]:
            size, sha = read_file(directory, entry["name"], owner, transfer.LIMITS[entry["name"]])
            require(size == entry["bytes"] and sha == entry["sha256"], "pair_payload_mismatch")
        require(set(os.listdir(directory)) == {"manifest.json", *transfer.LIMITS}
                and os.path.samestat(os.fstat(directory), pair.lstat()), "pair_inventory_changed")
    finally:
        os.close(directory)
    evidence = {"schema":"chezhi.compose.upgrade-local-pair.v1", "transaction_id":txn,
                "deployment_id":deployment, "runtime_manifest_sha256":manifest_sha,
                "system_identifier":system_id, "frozen_at":frozen_at, "pair_id":pair_id,
                "pair_manifest_sha256":expected}
    receipt = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",",":")).encode()).hexdigest()
    return {"state":"local_pair_verified", "evidence_sha256":receipt,
            "restore_verified":False, "deployment_authorized":False, "production_ready":False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", required=True, type=Path)
    for name in ("pair-id","pair-sha256","transaction-id","deployment-id","manifest-sha256",
                 "system-id","observed-system-id"):
        p.add_argument("--"+name, required=True)
    p.add_argument("--frozen-at", required=True, type=int)
    a = p.parse_args()
    try:
        result = verify(a.root, a.pair_id, a.pair_sha256,
                        (a.transaction_id,a.deployment_id,a.manifest_sha256),
                        a.system_id,a.observed_system_id,a.frozen_at,int(time.time()))
    except (Hold, OSError, ValueError, OverflowError):
        result = {"state":"hold", "restore_verified":False, "deployment_authorized":False, "production_ready":False}
    print(json.dumps(result, separators=(",",":")))
    return 0 if result["state"] == "local_pair_verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
