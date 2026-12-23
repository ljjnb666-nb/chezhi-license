#!/usr/bin/env python3
"""Review-only L2 manifest and local Docker inventory. Never deploy or pull."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

import compose_preflight

PROJECT = "chezhi-cloud"
SCHEMA = "chezhi.compose.manifest.v1"
SERVICES = ("postgres", "origin", "license_gateway", "admin_gateway")
INPUTS = {
    "origin": (65532, {"runtime-url", "csrf-key", "tls-cert", "tls-key", "signing-key", "recovery"}),
    "license_gateway": (65533, {"origin-ca", "tls-cert", "tls-key"}),
    "admin_gateway": (65534, {"origin-ca", "tls-cert", "tls-key", "access.conf"}),
}
HEX = re.compile(r"[0-9a-f]{64}")
IDENTITY = re.compile(r"[0-9a-f]{32}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,240}@sha256:[0-9a-f]{64}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class Hold(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def exact_keys(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)


def dns_host(value):
    if not isinstance(value, str) or len(value) > 253 or "." not in value:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        return all(LABEL.fullmatch(part) for part in value.split("."))


def canonical_path(value):
    return (isinstance(value, str) and len(value) <= 4096 and
            value.startswith("/") and value != "/" and
            not any(c in value for c in "\x00\r\n,:") and
            os.path.normpath(value) == value and not value.startswith("//"))


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "manifest_duplicate_key")
        result[name] = value
    return result


def validate(raw):
    try:
        data = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise Hold("manifest_invalid_json") from None
    require(exact_keys(data, ("schema", "project", "deployment_id", "pg_volume", "images", "hosts", "inputs")),
            "manifest_field_contract")
    require(data["schema"] == SCHEMA and data["project"] == PROJECT, "manifest_schema_or_project")
    identity = data["deployment_id"]
    require(isinstance(identity, str) and IDENTITY.fullmatch(identity), "manifest_deployment_id")
    require(data["pg_volume"] == f"{PROJECT}-{identity}-pg18", "manifest_volume_name")
    images = data["images"]
    require(exact_keys(images, SERVICES), "manifest_image_set")
    require(all(isinstance(v, str) and IMAGE.fullmatch(v) for v in images.values()), "manifest_immutable_images_required")
    require(len(set(images.values())) == len(SERVICES), "manifest_image_roles_not_distinct")
    hosts = data["hosts"]
    require(exact_keys(hosts, ("license", "admin")) and all(dns_host(v) for v in hosts.values()), "manifest_exact_hosts")
    require(hosts["license"] != hosts["admin"], "manifest_host_roles_not_distinct")
    paths = data["inputs"]
    require(exact_keys(paths, INPUTS) and all(canonical_path(v) for v in paths.values()), "manifest_input_paths")
    values = list(paths.values())
    require(all(not (a == b or a.startswith(b+"/") or b.startswith(a+"/"))
                for i, a in enumerate(values) for b in values[i+1:]), "manifest_input_paths_overlap")
    return data


def read_manifest(path, digest):
    require(isinstance(digest, str) and HEX.fullmatch(digest), "trusted_manifest_digest_required")
    require(canonical_path(path), "manifest_absolute_path_required")
    try:
        require(os.path.realpath(path) == path, "manifest_symlink_denied")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
                    and info.st_uid in (0, os.geteuid()) and info.st_nlink == 1, "manifest_permissions")
            raw = stream.read(16385)
    except OSError:
        raise Hold("manifest_unreadable") from None
    require(len(raw) <= 16384, "manifest_size")
    require(hashlib.sha256(raw).hexdigest() == digest, "manifest_digest_mismatch")
    return validate(raw)


def check_path(path, uid, directory):
    info = os.lstat(path)
    return (os.path.realpath(path) == str(path) and info.st_uid == uid and info.st_gid == uid
            and (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 if directory else
                 stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
                 and info.st_nlink == 1 and 0 < info.st_size <= 65536))


def protected_inputs(role, value):
    uid, names = INPUTS[role]
    root = Path(value)
    try:
        if not check_path(root, uid, True) or {p.name for p in root.iterdir()} != names:
            return False
        for name in names:
            item = root / name
            if name == "recovery":
                # Current runtime supports active key only. Do not silently ignore retained keys.
                if not check_path(item, uid, True) or {p.name for p in item.iterdir()} != {"active"}:
                    return False
                key = item / "active"
                if not check_path(key, uid, False) or key.stat().st_size != 32:
                    return False
            elif not check_path(item, uid, False):
                return False
            elif role == "admin_gateway" and name == "access.conf":
                # Match the actual Go gateway file contract, not the generic TLS limit.
                info = item.lstat()
                if stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1024:
                    return False
        return True
    except OSError:
        return False


def parse_inventory(raw):
    try:
        data = json.loads(raw or "null")
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def image_confirmed(reference, command):
    data = parse_inventory(command(["image", "inspect", "--format",
        '{"digests":{{json .RepoDigests}},"os":{{json .Os}},"arch":{{json .Architecture}}}', reference]))
    return (data is not None and data.get("os") == "linux" and data.get("arch") == "amd64"
            and isinstance(data.get("digests"), list) and reference in data["digests"])


def volume_confirmed(manifest, command):
    data = parse_inventory(command(["volume", "inspect", "--format",
        '{"name":{{json .Name}},"driver":{{json .Driver}},"scope":{{json .Scope}},"labels":{{json .Labels}},"options":{{json .Options}}}',
        manifest["pg_volume"]]))
    if not data or data.get("name") != manifest["pg_volume"] or data.get("driver") != "local" or data.get("scope") != "local":
        return False
    labels = data.get("labels")
    return (data.get("options") in (None, {}) and isinstance(labels, dict)
            and labels.get("com.chezhi.deployment-id") == manifest["deployment_id"]
            and labels.get("com.chezhi.volume-role") == "postgres18")


def volume_users(volume, command):
    """List all containers referencing a named volume, including stopped ones.

    None means inventory is unavailable or malformed, not an unused volume.
    This is a point-in-time observation, not an exclusive lock.
    """
    raw = command(["ps", "-aq", "--no-trunc", "--filter", "volume=" + volume])
    if not isinstance(raw, str):
        return None
    ids = raw.splitlines()
    if len(ids) != len(set(ids)) or not all(HEX.fullmatch(i) for i in ids):
        return None
    return set(ids)


def assess(manifest, command=compose_preflight.command, inputs_check=protected_inputs):
    blockers = []
    for role in SERVICES:
        if not image_confirmed(manifest["images"][role], command):
            blockers.append("image_unconfirmed_" + role)
    if not volume_confirmed(manifest, command):
        blockers.append("volume_identity_labels_unconfirmed")
    users = volume_users(manifest["pg_volume"], command)
    if users is None:
        blockers.append("volume_users_inventory_unavailable")
    elif users:
        blockers.append("database_volume_already_referenced")
    for role in INPUTS:
        if not inputs_check(role, manifest["inputs"][role]):
            blockers.append("protected_inputs_unconfirmed_" + role)
    existing = command(["ps", "-aq", "--filter", "label=com.docker.compose.project=" + PROJECT])
    if existing is None:
        blockers.append("project_inventory_unavailable")
    elif existing:
        blockers.append("existing_project_requires_lifecycle_reconciliation")
    # Local image digests and volume labels are not publisher trust or DB identity.
    return {"schema": "chezhi.compose.plan.v1", "state": "hold" if blockers else "inventory_pass",
            "manifest_digest_verified": True, "blockers": blockers,
            "remaining_gates": ["publisher_trust", "database_identity", "retained_key_inventory",
                                "admin_access_egress", "transaction_engine", "paired_restore", "target_preflight"],
            "deployment_authorized": False, "production_ready": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        report = assess(read_manifest(args.manifest, args.manifest_sha256))
    except Hold as exc:
        report = {"schema": "chezhi.compose.plan.v1", "state": "hold", "manifest_digest_verified": False,
                  "blockers": [str(exc)], "deployment_authorized": False, "production_ready": False}
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["state"] == "inventory_pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
