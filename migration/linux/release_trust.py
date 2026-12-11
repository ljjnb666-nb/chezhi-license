#!/usr/bin/env python3
"""Offline signed release gate. No signing, pulling, installing or deploying."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import compose_plan as plan
from compose_plan import Hold, require, exact_keys, unique_object

SCHEMA = "chezhi.compose.release.v1"
ROLES = plan.SERVICES + ("paired_backup", "paired_rehearsal")
# Bundle root preserves the reviewed migration/ layout. Include the
# imported M14 validator, not just the immediate controller entrypoints.
FILES = tuple("migration/linux/"+name for name in (
    "compose.runtime-candidate.yml", "compose.admin-candidate.yml",
    "compose_plan.py", "compose_preflight.py", "preflight.py",
    "runtime_adoption.py", "database_identity.py", "deployment_txn.py", "controller_executor.py", "operation_authorization.py", "lifecycle_actions.py", "offline_pg_identity.py", "cloud_lifecycle_adapter.py", "cloud_install_adapter.py", "cloud_command.py", "host_custody.py", "upgrade_lineage.py",
    "daily_backup.py", "backup_schedule.py", "ops_status.py",
    "upgrade_backup_gate.py", "upgrade_contract.py", "upgrade_switch.py", "cloud_upgrade_adapter.py", "cloud_upgrade_command.py", "cloud_activation_command.py", "chezhi_cloud.py", "host_evidence.py", "release_trust.py", "deployment_entry.py", "fresh_inputs.py", "bootstrap_tls.py",
    "systemd/chezhi-cloud-ops-status.service", "systemd/chezhi-cloud-ops-status.timer",
)) + ("migration/termux/paired-transfer.py",)
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def read_regular(path, limit, private=False):
    require(plan.canonical_path(str(path)) and path.resolve() == path, "release_path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
                and (not private or stat.S_IMODE(before.st_mode) in (0o400, 0o600))
                and 0 < before.st_size <= limit, "release_file_permissions_or_size")
        raw = stream.read(limit+1)
        after = os.fstat(stream.fileno())
        require(len(raw) == before.st_size == after.st_size
                and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after,path.lstat()), "release_file_changed")
        return raw


def verify_signature(raw, signature, key, expected_key):
    require(match(plan.HEX,expected_key) and sha(key)==expected_key,
            "release_public_key_pin")
    require(len(key)==44 and key.startswith(SPKI_PREFIX) and len(signature)==64,
            "release_ed25519_contract")
    # OpenSSL receives the exact bytes, not a reopened caller-controlled path.
    # All scratch files contain public verification material only.
    with tempfile.TemporaryDirectory(prefix="chezhi-release-verify-") as directory:
        root=Path(directory)
        for name,data in (("release",raw),("signature",signature),("public.der",key)):
            fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as stream:
                stream.write(data)
        try:
            p=subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin","-keyform","DER",
                              "-inkey",str(root/"public.der"),"-rawin","-in",str(root/"release"),
                              "-sigfile",str(root/"signature")],
                             env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False)
        except (OSError,subprocess.SubprocessError):
            raise Hold("release_signature_tool_unavailable") from None
        require(p.returncode==0,"release_signature_invalid")


def validate(raw, expected_commit, minimum_sequence):
    require(match(COMMIT,expected_commit) and type(minimum_sequence) is int
            and 1<=minimum_sequence<2**63,"release_trusted_baseline")
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("release_json") from None
    require(exact_keys(data,("schema","source_commit","sequence","platform","images","files"))
            and data["schema"]==SCHEMA and data["platform"]=="linux/amd64"
            and data["source_commit"]==expected_commit,"release_identity")
    require(type(data["sequence"]) is int and minimum_sequence<=data["sequence"]<2**63,
            "release_sequence_rollback")
    require(exact_keys(data["images"],ROLES),"release_image_roles")
    for item in data["images"].values():
        require(exact_keys(item,("reference","image_id")) and match(plan.IMAGE,item["reference"])
                and match(IMAGE_ID,item["image_id"]),"release_image_contract")
    require(len({v["reference"] for v in data["images"].values()})==len(ROLES)
            and len({v["image_id"] for v in data["images"].values()})==len(ROLES),"release_duplicate_images")
    require(exact_keys(data["files"],FILES) and all(match(plan.HEX,x) for x in data["files"].values()),
            "release_file_inventory")
    return data


def verify_bundle(raw, signature, key, expected_key, expected_commit, minimum_sequence, root):
    verify_signature(raw,signature,key,expected_key)
    data=validate(raw,expected_commit,minimum_sequence)
    require(root.is_dir() and root.resolve()==root and plan.canonical_path(str(root)),"release_bundle_root")
    for name in FILES:
        require(sha(read_regular(root/name,1<<20))==data["files"][name],"release_controller_file_mismatch")
    return data


def verify_local(data, manifest, command):
    for role in plan.SERVICES:
        require(manifest["images"][role]==data["images"][role]["reference"],"release_runtime_image_mismatch")
    for item in data["images"].values():
        actual=plan.parse_inventory(command(["image","inspect","--format",
              '{"id":{{json .Id}},"digests":{{json .RepoDigests}},"os":{{json .Os}},"arch":{{json .Architecture}}}',
              item["reference"]]))
        require(actual is not None and actual.get("id")==item["image_id"]
                and actual.get("os")=="linux" and actual.get("arch")=="amd64"
                and isinstance(actual.get("digests"),list) and item["reference"] in actual["digests"],
                "release_local_image_mismatch")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("release","signature","public-key","bundle-root","manifest"):
        p.add_argument("--"+name,required=True,type=Path)
    for name in ("public-key-sha256","source-commit","manifest-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--minimum-sequence",required=True,type=int)
    a=p.parse_args()
    result={"schema":"chezhi.compose.release-verification.v1","state":"hold",
            "publisher_signature_verified":False,"local_images_verified":False,
            "deployment_authorized":False,"production_ready":False}
    try:
        raw=read_regular(a.release,32768)
        data=verify_bundle(raw,read_regular(a.signature,64),read_regular(a.public_key,44),
                           a.public_key_sha256,a.source_commit,a.minimum_sequence,a.bundle_root)
        result["publisher_signature_verified"]=True
        manifest=plan.read_manifest(str(a.manifest),a.manifest_sha256)
        verify_local(data,manifest,plan.compose_preflight.command)
        result.update(state="release_verified",local_images_verified=True,release_sha256=sha(raw),
                      sequence=data["sequence"])
    except (Hold,OSError,ValueError,TypeError,KeyError,AttributeError):
        pass
    print(json.dumps(result,separators=(",",":")))
    return 0 if result["state"]=="release_verified" else 1


if __name__=="__main__":
    raise SystemExit(main())
