#!/usr/bin/env python3
"""Idempotent receiver-side encrypted backup synchronization, Linux/WSL.

Consumes an independently authenticated queue of digests and already
transported age ciphertexts. No networking, plaintext persistence, source
deletion, receipt issuance or automatic trust of transport metadata.
"""
import argparse
import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_transfer", Path(__file__).with_name("paired-transfer.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
require = t.require
SCHEMA = "chezhi.pair.sync-queue.v1"

def read_private(path, limit):
    with t.input_file(path, limit) as (stream, size):
        raw = t.exact(stream, size)
        require(not stream.read(1))
        return raw

@contextlib.contextmanager
def lease(root):
    fd = os.open(root / ".sync.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def queue(raw, expected):
    t.digest_ok(expected)
    require(t.sha(raw) == expected)
    obj = json.loads(raw, object_pairs_hook=t.unique_object)
    require(isinstance(obj, dict) and set(obj) == {"schema", "pairs"} and obj["schema"] == SCHEMA)
    require(isinstance(obj["pairs"], list) and 1 <= len(obj["pairs"]) <= 35)
    seen = set()
    for row in obj["pairs"]:
        require(isinstance(row, dict) and set(row) == {"id", "manifest_sha256", "ciphertext_sha256"})
        pair_id = row["id"]
        require(isinstance(pair_id, str) and t.ID.fullmatch(pair_id) and pair_id not in seen)
        seen.add(pair_id)
        t.datetime.datetime.strptime(pair_id[:16], "%Y%m%dT%H%M%SZ")
        t.digest_ok(row["manifest_sha256"])
        t.digest_ok(row["ciphertext_sha256"])
    return obj["pairs"]

def metadata(row):
    return json.dumps({"schema": "chezhi.pair.encrypted-custody.v1", **row,
                       "restore_verified": False, "deletion_authorized": False},
                      separators=(",", ":"), sort_keys=True).encode()

def check_cipher(path, digest):
    with t.input_file(path, t.MAX_WIRE) as (src, _):
        require(t.hash_stream(src) == digest)
        os.fsync(src.fileno())

def verify_cipher(path, identity, workspace, row):
    # Use existing native TOC/full-decode and age authenticated receive.
    # The decrypted pair exists only in a private temporary directory.
    with tempfile.TemporaryDirectory(prefix=".verify-", dir=workspace) as tmp:
        t.receive_pair(path, identity, Path(tmp), row["id"],
                       row["ciphertext_sha256"], row["manifest_sha256"])

def sync(transport, custody, identity, queue_file, queue_digest):
    require(transport.is_absolute() and transport.is_dir() and not transport.is_symlink())
    t.private_dir(custody)
    t.private_dir(identity.parent)
    t.private_dir(queue_file.parent)
    require(transport.resolve() != custody.resolve())
    require(not custody.resolve().is_relative_to(transport.resolve()))
    require(not transport.resolve().is_relative_to(custody.resolve()))
    require(not identity.resolve().is_relative_to(transport.resolve()))
    require(not identity.resolve().is_relative_to(custody.resolve()))
    require(not queue_file.resolve().is_relative_to(transport.resolve()))
    require(not queue_file.resolve().is_relative_to(custody.resolve()))
    rows = queue(read_private(queue_file, 32768), queue_digest)
    results = []
    with lease(custody):
        for row in rows:
            pair_id = row["id"]
            name = pair_id + ".pair.age"
            target = custody / pair_id
            if os.path.lexists(target):
                t.private_dir(target)
                require({p.name for p in target.iterdir()} == {name, "custody.json"})
                require(read_private(target / "custody.json", 8192) == metadata(row))
                check_cipher(target / name, row["ciphertext_sha256"])
                verify_cipher(target / name, identity, custody, row)
                t.sync_dir(target)
                t.sync_dir(custody)
                results.append({"id": pair_id, "status": "already_verified"})
                continue
            source = transport / name
            if not os.path.lexists(source):
                results.append({"id": pair_id, "status": "awaiting_transport"})
                continue
            with tempfile.TemporaryDirectory(prefix=".sync-", dir=custody) as tmp:
                work = Path(tmp)
                stage = work / "encrypted"
                stage.mkdir(mode=0o700)
                cipher = stage / name
                with t.input_file(source, t.MAX_WIRE, private=False) as (src, size):
                    t.space(custody, 4 * size)
                    with t.output_file(cipher) as dst:
                        require(t.copy_exact(src, dst, size) == row["ciphertext_sha256"] and not src.read(1))
                verify_cipher(cipher, identity, work, row)
                with t.output_file(stage / "custody.json") as dst:
                    dst.write(metadata(row))
                t.sync_dir(stage)
                t.publish_dir(stage, target)
            results.append({"id": pair_id, "status": "copied_verified"})
    return {"schema": "chezhi.pair.sync-result.v1", "pairs": results,
            "restore_verified": False, "deletion_authorized": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transport", type=Path)
    parser.add_argument("custody", type=Path)
    parser.add_argument("identity", type=Path)
    parser.add_argument("trusted_queue", type=Path)
    parser.add_argument("trusted_queue_sha256")
    a = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, t.alarm_handler)
    signal.alarm(600)
    try:
        result = sync(a.transport, a.custody, a.identity, a.trusted_queue, a.trusted_queue_sha256)
        print(json.dumps(result, separators=(",", ":")))
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_SYNC_HOLD: preserve source and custody; inspect trusted queue and encrypted copies", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
