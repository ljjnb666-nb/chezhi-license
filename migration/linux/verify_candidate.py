"""L2 read-only verifier for the exact L1 native candidate ZIP layout.

Use a trusted checkout of this verifier, not a copy from the unverified ZIP.
The expected SHA256 and checkout commit must come from independent approved
build evidence. A successful verification is NOT permission to deploy.
"""
import argparse
import hashlib
import io
import json
import re
import stat
import struct
import zipfile

MAX_ZIP = 128 * 1024**2
MAX_FILE = 64 * 1024**2
MAX_TOTAL = 256 * 1024**2
BINARIES = {"chezhi-server", "chezhi-license-gateway", "chezhi-admin-gateway", "resolve-jwks"}
FILES = BINARIES | {
    "NOTICE", "source-commit.txt", "migration/linux/README.md",
    "migration/linux/preflight.py", "migration/postgres_runtime_grants.sql",
    "migration/card-reveal/runtime-grants-candidate.sql",
    "migration/card-reveal/PRODUCTION-HANDOFF.md",
    "migration/card-reveal/M14-PAIRED-BACKUP.md",
} | {"migration/termux/paired-" + x + ".py" for x in
     ("transfer", "sync", "restore", "retention", "receipt", "status", "retire", "purge")}
MANIFEST = "SHA256SUMS"
NOTICE = b"UNSIGNED NATIVE LINUX CANDIDATE; not installer, not production approval\n"


class Reject(ValueError):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, code):
    if not condition:
        raise Reject(code)


def verify(raw, expected_sha, expected_commit):
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha), "invalid_trusted_digest")
    require(re.fullmatch(r"[0-9a-f]{40}", expected_commit), "invalid_trusted_commit")
    require(0 < len(raw) <= MAX_ZIP, "archive_size")
    require(sha(raw) == expected_sha, "archive_digest")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = [x.filename for x in infos]
        require(len(names) == len(FILES) + 1 and set(names) == FILES | {MANIFEST},
                "archive_inventory")
        require(sum(x.file_size for x in infos) <= MAX_TOTAL, "expanded_size")
        for x in infos:
            require(x.orig_filename == x.filename and not x.is_dir() and
                    stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG) and
                    not (x.flag_bits & 1) and x.compress_type in
                    (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                    "archive_entry_type")
            require(0 < x.file_size <= MAX_FILE, "entry_size")
        require(archive.getinfo(MANIFEST).file_size <= 16384, "manifest_size")
        manifest = {}
        for line in archive.read(MANIFEST).decode("ascii").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  \./([A-Za-z0-9_./-]+)", line)
            require(match is not None, "manifest_format")
            digest, name = match.groups()
            require(name in FILES and name not in manifest, "manifest_inventory")
            manifest[name] = digest
        require(set(manifest) == FILES, "manifest_inventory")
        for name in sorted(FILES):
            with archive.open(name) as stream:
                h = hashlib.sha256()
                header = stream.read(64)
                h.update(header)
                size = len(header)
                for block in iter(lambda: stream.read(1024**2), b""):
                    size += len(block)
                    require(size <= MAX_FILE, "entry_size")
                    h.update(block)
                require(size == archive.getinfo(name).file_size, "entry_size")
                require(h.hexdigest() == manifest[name], "entry_digest")
                if name in BINARIES:
                    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
                            and struct.unpack_from("<H", header, 16)[0] in (2, 3)
                            and struct.unpack_from("<H", header, 18)[0] == 62
                            and struct.unpack_from("<I", header, 20)[0] == 1,
                            "native_architecture")
        require(archive.getinfo("source-commit.txt").file_size == 41 and
                archive.read("source-commit.txt") == (expected_commit + "\n").encode(),
                "source_commit")
        require(archive.getinfo("NOTICE").file_size == len(NOTICE) and
                archive.read("NOTICE") == NOTICE, "candidate_notice")
    return {"schema": "chezhi.linux.candidate-verification.v1",
            "state": "verified", "files": len(FILES),
            "archive_sha256": expected_sha, "checkout_commit": expected_commit,
            "deployment_authorized": False, "signature_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--checkout-commit", required=True)
    args = parser.parse_args()
    try:
        with open(args.archive, "rb") as stream:
            raw = stream.read(MAX_ZIP + 1)
        result = verify(raw, args.sha256, args.checkout_commit)
        code = 0
    except Reject as exc:
        result = {"state": "hold", "reason": str(exc)}
        code = 1
    except (OSError, UnicodeError, RuntimeError, ValueError, EOFError,
            zipfile.BadZipFile, NotImplementedError):
        result = {"state": "hold", "reason": "unreadable_candidate"}
        code = 1
    result["deployment_authorized"] = False
    result["schema"] = "chezhi.linux.candidate-verification.v1"
    print(json.dumps(result, separators=(",", ":")))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
