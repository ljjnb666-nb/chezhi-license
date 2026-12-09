#!/usr/bin/env python3
"""Offline age transfer of a complete V12 pair. POSIX/WSL private storage only.

No DB connections, key export, network, deletion of source, or restore receipt.
The two trusted digests must come from an independently verified local channel.
"""
import argparse
import contextlib
import ctypes
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import tempfile

MAGIC = b"CHEZHI-PAIR-TRANSFER-v1\n"
LIMITS = {"database.dump": 512 << 20, "vault.archive": (32 << 20) + 64}
MAX_WIRE = (550 << 20)
ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}")
DIGEST = re.compile(r"[0-9a-f]{64}")
RECIPIENT = re.compile(r"age1[0-9a-z]{58}")
CHUNK = 1 << 20

class Hold(Exception):
    pass

def require(ok):
    if not ok:
        raise Hold("transfer invariant failed")

def digest_ok(value):
    require(isinstance(value, str) and DIGEST.fullmatch(value))

def private_dir(path):
    st = path.lstat()
    require(path.is_absolute() and stat.S_ISDIR(st.st_mode) and
            stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid())

@contextlib.contextmanager
def input_file(path, limit, private=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit)
        if private:
            require(st.st_uid == os.geteuid() and st.st_nlink == 1 and
                    stat.S_IMODE(st.st_mode) == 0o600)
        yield stream, st.st_size

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

@contextlib.contextmanager
def output_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        yield stream
        stream.flush()
        os.fsync(stream.fileno())

def exact(stream, n):
    data = stream.read(n)
    require(len(data) == n)
    return data

def copy_exact(src, dst, size):
    h = hashlib.sha256()
    while size:
        data = exact(src, min(size, CHUNK))
        dst.write(data)
        h.update(data)
        size -= len(data)
    return h.hexdigest()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result

def manifest(raw, pair_id, expected):
    digest_ok(expected)
    require(0 < len(raw) <= 8192 and sha(raw) == expected and ID.fullmatch(pair_id))
    datetime.datetime.strptime(pair_id[:16], "%Y%m%dT%H%M%SZ")
    m = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(m, dict) and set(m) == {"version", "id", "created_utc", "database", "files"})
    require(type(m["version"]) is int and m["version"] == 1 and m["id"] == pair_id)
    require(isinstance(m["database"], str) and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", m["database"]))
    require(isinstance(m["created_utc"], str) and m["created_utc"].endswith("Z"))
    datetime.datetime.fromisoformat(m["created_utc"].replace("Z", "+00:00"))
    require(isinstance(m["files"], list) and len(m["files"]) == 2)
    for row, name in zip(m["files"], LIMITS):
        require(isinstance(row, dict) and set(row) == {"name", "bytes", "sha256"} and row["name"] == name)
        require(type(row["bytes"]) is int and 0 < row["bytes"] <= LIMITS[name])
        digest_ok(row["sha256"])
    return m

@contextlib.contextmanager
def child(args, **kwargs):
    # Native tools are installed and trusted by the local operator.
    # Do not print diagnostic output containing paths or database data.
    proc = subprocess.Popen(args, stderr=subprocess.DEVNULL, **kwargs)
    try:
        yield proc
        require(proc.wait(timeout=20) == 0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                stream.close()

def space(path, required):
    require(shutil.disk_usage(path).free >= required + (1 << 30))

def export_pair(root, pair_id, recipient, out, expected):
    require(ID.fullmatch(pair_id) and RECIPIENT.fullmatch(recipient))
    private_dir(root)
    private_dir(out)
    lock_fd = os.open(root / ".daily.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(lock_fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = root / pair_id
        private_dir(source)
        require({p.name for p in source.iterdir()} == set(LIMITS) | {"manifest.json"})
        with input_file(source / "manifest.json", 8192) as (src, n):
            raw = exact(src, n)
        m = manifest(raw, pair_id, expected)
        target = out / (pair_id + ".pair.age")
        require(not os.path.lexists(target))
        space(out, sum(row["bytes"] for row in m["files"]) + (1 << 20))
        with tempfile.TemporaryDirectory(prefix=".pair-export-", dir=out) as tmp:
            staged = Path(tmp) / "encrypted"
            with output_file(staged) as encrypted:
                with child(["age", "-r", recipient], stdin=subprocess.PIPE, stdout=encrypted) as proc:
                    proc.stdin.write(MAGIC + struct.pack(">I", len(raw)) + raw)
                    for row in m["files"]:
                        with input_file(source / row["name"], LIMITS[row["name"]]) as (src, size):
                            require(size == row["bytes"])
                            require(copy_exact(src, proc.stdin, size) == row["sha256"] and not src.read(1))
                    proc.stdin.close()
            with input_file(staged, MAX_WIRE) as (src, n):
                encrypted_hash = hashlib.file_digest(src, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hash_stream(src)
            # No overwrite: hard-link the fully synced ciphertext, then unlink
            # staging. A crash may leave an extra private encrypted link only.
            os.link(staged, target, follow_symlinks=False)
            staged.unlink()
            sync_dir(out)
        return encrypted_hash
    finally:
        os.close(lock_fd)

def hash_stream(src):
    h = hashlib.sha256()
    for data in iter(lambda: src.read(CHUNK), b""):
        h.update(data)
    return h.hexdigest()

def verify_dump(path):
    result = subprocess.run(["pg_restore", "--list", str(path)], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=60, check=True)
    require(len(result.stdout) <= (2 << 20))
    counts = {}
    for line in result.stdout.decode("utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 7 and parts[3:5] == ["TABLE", "DATA"]:
            key = ".".join(parts[5:7])
            counts[key] = counts.get(key, 0) + 1
    require(counts.get("chezhi_card_recovery.sealed", 0) == 0)
    for key in ("public.chezhi_cards", "chezhi_card_recovery.expected", "chezhi_card_recovery.policy"):
        require(counts.get(key) == 1)
    subprocess.run(["pg_restore", "--exit-on-error", "-f", os.devnull, str(path)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=True)

def publish_dir(source, target):
    # Linux/WSL only: atomic no-replace, never fall back to overwrite.
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(fn is not None)
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    require(fn(-100, os.fsencode(source), -100, os.fsencode(target), 1) == 0)
    sync_dir(target.parent)

def receive_pair(ciphertext, identity, out, pair_id, expected_ciphertext, expected_manifest):
    digest_ok(expected_ciphertext)
    digest_ok(expected_manifest)
    require(ID.fullmatch(pair_id))
    private_dir(out)
    private_dir(identity.parent)
    target = out / pair_id
    require(not os.path.lexists(target))
    # The input can be an encrypted USB copy in untrusted storage. Copy it
    # once to private storage, check the independently trusted digest, and
    # decrypt only that immutable private copy.
    with input_file(identity, 65536) as (key, _):
        with tempfile.TemporaryDirectory(prefix=".pair-receive-", dir=out) as tmp:
            work = Path(tmp)
            encrypted = work / "encrypted"
            with input_file(ciphertext, MAX_WIRE, private=False) as (src, n):
                space(out, 2 * n)
                with output_file(encrypted) as dst:
                    require(copy_exact(src, dst, n) == expected_ciphertext and not src.read(1))
            pair = work / "pair"
            pair.mkdir(mode=0o700)
            # The private key is accessed by descriptor, not a mutable pathname.
            with child(["age", "-d", "-i", "/proc/self/fd/" + str(key.fileno()), str(encrypted)],
                       stdout=subprocess.PIPE, pass_fds=(key.fileno(),)) as proc:
                require(exact(proc.stdout, len(MAGIC)) == MAGIC)
                n = struct.unpack(">I", exact(proc.stdout, 4))[0]
                require(0 < n <= 8192)
                raw = exact(proc.stdout, n)
                m = manifest(raw, pair_id, expected_manifest)
                space(out, sum(row["bytes"] for row in m["files"]))
                with output_file(pair / "manifest.json") as dst:
                    dst.write(raw)
                for row in m["files"]:
                    with output_file(pair / row["name"]) as dst:
                        require(copy_exact(proc.stdout, dst, row["bytes"]) == row["sha256"])
                require(not proc.stdout.read(1))
            verify_dump(pair / "database.dump")
            sync_dir(pair)
            publish_dir(pair, target)
    return expected_manifest

def alarm_handler(*_):
    raise Hold("transfer timeout")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    sender = sub.add_parser("export")
    sender.add_argument("root", type=Path)
    sender.add_argument("pair_id")
    sender.add_argument("recipient")
    sender.add_argument("out", type=Path)
    sender.add_argument("manifest_sha256")
    receiver = sub.add_parser("receive")
    receiver.add_argument("ciphertext", type=Path)
    receiver.add_argument("identity", type=Path)
    receiver.add_argument("out", type=Path)
    receiver.add_argument("pair_id")
    receiver.add_argument("ciphertext_sha256")
    receiver.add_argument("manifest_sha256")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(600)
    try:
        if args.operation == "export":
            result = export_pair(args.root, args.pair_id, args.recipient, args.out, args.manifest_sha256)
            print("PAIR_TRANSFER_EXPORTED ciphertext_sha256=" + result)
        else:
            result = receive_pair(args.ciphertext, args.identity, args.out, args.pair_id,
                                  args.ciphertext_sha256, args.manifest_sha256)
            print("PAIR_TRANSFER_RECEIVED manifest_sha256=" + result + " restore_verified=false")
    except (Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_TRANSFER_HOLD: preserve source and inspect trusted digests, storage and local tools")
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
