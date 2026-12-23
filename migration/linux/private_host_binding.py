#!/usr/bin/env python3
"""Read-only host helper binding; never installs or removes anything.

The caller must independently verify the publisher signature and release
sequence before invoking this gate. It cannot authorize a host operation.
"""
import hashlib
import os
from pathlib import Path
import stat

import private_deployment_contract as contract
from compose_plan import require, HEX
import release_trust as trust

HELPER_PATH = Path("/usr/lib/chezhi-private-admin/chezhi-private-unix")


def trusted_directory(path):
    info = path.lstat()
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
            and not info.st_mode & 0o022)


def verify_helper_digest(expected):
    require(trust.match(HEX, expected) and expected != "0"*64, "private_helper_digest_required")
    path = HELPER_PATH
    require(path.resolve() == path, "private_helper_symlink")
    for level, parent in enumerate(path.parents):
        require(trusted_directory(parent), "private_helper_ancestor_boundary_"+str(level))
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_gid == 0
                and stat.S_IMODE(before.st_mode) == 0o555 and before.st_nlink == 1
                and 64 <= before.st_size <= 16<<20, "private_helper_file_boundary")
        raw = stream.read((16<<20)+1)
        after = os.fstat(stream.fileno())
        require(len(raw) == before.st_size == after.st_size
                and before.st_mtime_ns == after.st_mtime_ns
                and before.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after, path.lstat()), "private_helper_changed")
    require(raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\x3e\x00",
            "private_helper_amd64_elf")
    require(hashlib.sha256(raw).hexdigest() == expected, "private_helper_digest_mismatch")
    return {"state":"helper_digest_verified", "deployment_authorized":False,
            "production_ready":False, "ssh_custody_verified":False}


def verify_installed_helper(release):
    require(isinstance(release,dict) and release.get("schema")==contract.RELEASE
            and set(release.get("files",{}))==set(contract.FILES),
            "private_helper_release_contract")
    return verify_helper_digest(release["files"][contract.HELPER])
