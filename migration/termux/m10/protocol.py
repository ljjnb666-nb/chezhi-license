"""M10 storage and authenticated release intake. No operator-supplied paths or URLs."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_ARCHIVE = 96 * 1024 * 1024
BINARIES = ("chezhi-server", "admin-gateway", "chezhi-gateway-android-arm64")
NAMES = {*BINARIES, "source-commit.txt"}


class Hold(Exception):
    pass


def json_data(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise Hold("duplicate_json_key")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def private_dir(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise Hold("untrusted_private_directory")
    return path


def read_file(path, limit, private=True):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise Hold("untrusted_file")
        if private and info.st_mode & 0o077:
            raise Hold("untrusted_file_mode")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Hold("file_size_limit")
    return data


def sync_directory(path):
    with contextlib.ExitStack() as stack:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        os.fsync(fd)


def atomic(path, data, mode=0o600):
    private_dir(path.parent)
    fd, name = tempfile.mkstemp(prefix=".m10-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def lease(path, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags | (os.O_CREAT if create else 0), 0o600), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
            raise Hold("untrusted_lock")
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise Hold("maintenance_busy") from e
        yield


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf_arm64(data):
    return (len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(data[16:18], "little") in (2, 3)
            and data[18:20] == b"\xb7\x00" and data[20:24] == b"\x01\x00\x00\x00")


def verified_release(key, manifest, signature, archive, openssl, env):
    if len(signature) != 64:
        raise Hold("invalid_release_signature")
    with tempfile.TemporaryDirectory() as directory:
        paths = [Path(directory) / n for n in ("key", "manifest", "signature")]
        for file, data in zip(paths, (key, manifest, signature), strict=True):
            file.write_bytes(data)
        converted = subprocess.run([openssl, "pkey", "-pubin", "-in", paths[0], "-outform", "DER"],
                                   capture_output=True, env=env, timeout=10, check=False)
        if converted.returncode or not converted.stdout.startswith(bytes.fromhex("302a300506032b6570032100")) or len(converted.stdout) != 44:
            raise Hold("invalid_ed25519_trust_anchor")
        result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", paths[0],
                                 "-rawin", "-in", paths[1], "-sigfile", paths[2]],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=10, check=False)
        if result.returncode:
            raise Hold("invalid_release_signature")
    meta = json_data(manifest)
    if (not isinstance(meta, dict) or set(meta) != {"schema", "channel", "sequence", "commit", "target", "postgres", "archive_sha256", "files"}
            or meta["schema"] != "chezhi.release.v1" or meta["channel"] != "stable"
            or meta["target"] != "android-arm64" or type(meta["sequence"]) is not int or not 10 <= meta["sequence"] < 2**31
            or type(meta["postgres"]) is not int or meta["postgres"] != 18
            or not isinstance(meta["commit"], str) or not COMMIT.fullmatch(meta["commit"])
            or not isinstance(meta["files"], dict) or set(meta["files"]) != NAMES
            or any(not isinstance(value, str) or not DIGEST.fullmatch(value) for value in meta["files"].values())
            or len(archive) > MAX_ARCHIVE or sha(archive) != meta["archive_sha256"]):
        raise Hold("invalid_release_manifest")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        files = z.infolist()
        if len(files) != len(NAMES) or {entry.filename for entry in files} != NAMES or sum(x.file_size for x in files) > MAX_ARCHIVE:
            raise Hold("unexpected_release_members")
        for entry in files:
            if stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG) or entry.flag_bits & 1:
                raise Hold("unsafe_release_member")
        payload = {name: z.read(name) for name in NAMES}
    if any(sha(data) != meta["files"][name] for name, data in payload.items()):
        raise Hold("invalid_release_file_digest")
    if payload["source-commit.txt"] != (meta["commit"] + "\n").encode() or not all(elf_arm64(payload[n]) for n in BINARIES):
        raise Hold("wrong_release_architecture_or_commit")
    return meta, payload
