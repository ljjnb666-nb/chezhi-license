#!/usr/bin/env python3
"""Private management V2 read-only contract. Never installs, adopts or deploys.

V1 validators and mutating controllers are unchanged and reject V2 documents.
An approved manifest digest is independent of publisher release trust.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import compose_plan as p
import release_trust as r
from compose_plan import require, Hold, exact_keys

SCHEMA = "chezhi.compose.manifest.v2"
RELEASE = "chezhi.compose.release.v2"
SERVICES = p.SERVICES + ("private_unix",)
ROLES = r.ROLES + ("private_unix",)
SOCKET_DIR = "/run/chezhi-private-admin"
HELPER = "bin/chezhi-private-unix-linux-amd64"
ADMIN_FILES = {"origin-ca", "tls-cert", "tls-key", "client-ca", "client-pin"}
EXTRA_FILES = ("migration/linux/compose.private-admin-candidate.yml",
               "migration/linux/private_deployment_contract.py",
               "migration/linux/private_runtime_adoption.py",
               "migration/linux/private_host_binding.py",
               "migration/linux/private_lifecycle_adapter.py",
               "migration/linux/private_ssh_policy.py",
               "migration/linux/private_operation.py",
               "migration/linux/private_upgrade.py",
               "migration/linux/private_upgrade_driver.py",
               "migration/linux/private_activation.py",
               "migration/linux/private_install.py",
               "migration/linux/cloud_host_resources.py",
               "migration/linux/cloud_resource_publish.py",
               "migration/linux/systemd/chezhi-cloud-resources.service",
               "migration/linux/systemd/chezhi-cloud-resources.timer",
               "migration/linux/cloud_controller_publish.py",
               "migration/linux/systemd/chezhi-cloud-controller-publish.service",
               "migration/linux/systemd/chezhi-cloud-controller-publish.timer",
               "migration/linux/cloud_runtime_publish.py",
               "migration/linux/systemd/chezhi-cloud-runtime-publish.service",
               "migration/linux/systemd/chezhi-cloud-runtime-publish.timer",
               "migration/linux/compose.cloud-monitoring-candidate.yml",
               "migration/linux/compose.release-readonly-candidate.yml",
               "migration/linux/compose.release-drafts-candidate.yml",
               "migration/linux/cloud_monitoring_contract.py",
               "migration/linux/systemd/chezhi-cloud-monitoring.conf",
               "migration/linux/monitored_manifest.py",
               "migration/linux/monitored_install.py",
               "migration/linux/monitored_operation.py",
               "migration/linux/monitored_upgrade.py",
               "migration/linux/monitored_activation.py", HELPER)
FILES = r.FILES + EXTRA_FILES
LEGACY_FILES = tuple(name for name in FILES if "/compose.release-" not in name)
PHONE_HOST = "admin.082515.online"
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/-]+")


def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=p.unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise Hold("private_contract_json") from None


def validate_manifest(raw):
    data = parse(raw)
    require(exact_keys(data, ("schema", "project", "deployment_id", "pg_volume",
                              "images", "hosts", "inputs", "private_admin"))
            and data["schema"] == SCHEMA, "private_manifest_schema")
    images = data["images"]
    require(exact_keys(images, SERVICES)
            and all(r.match(p.IMAGE, v) for v in images.values())
            and len(set(images.values())) == len(SERVICES), "private_manifest_images")
    # Reuse V1 structural validation only, not its Access input or executor.
    legacy = {k: v for k, v in data.items() if k != "private_admin"}
    legacy.update(schema=p.SCHEMA, images={k: images[k] for k in p.SERVICES})
    p.validate(json.dumps(legacy))
    require(data["hosts"]["admin"] != PHONE_HOST, "private_manifest_phone_host")
    for path in data["inputs"].values():
        require(SAFE_PATH.fullmatch(path) and not (
            path == SOCKET_DIR or path.startswith(SOCKET_DIR+"/") or SOCKET_DIR.startswith(path+"/")),
            "private_manifest_path_boundary")
    policy = data["private_admin"]
    require(exact_keys(policy, ("mode", "peer_uid", "peer_gid", "client_ca_sha256",
                                "client_pin_sha256")) and policy["mode"] == "mtls-unix-ssh",
            "private_manifest_policy")
    for name in ("peer_uid", "peer_gid"):
        require(type(policy[name]) is int and 1000 <= policy[name] < 65534,
                "private_manifest_peer_identity")
    for name in ("client_ca_sha256", "client_pin_sha256"):
        require(r.match(p.HEX, policy[name]) and policy[name] != "0"*64,
                "private_manifest_policy_digest")
    return data


def read_manifest(path, digest):
    require(r.match(p.HEX, digest), "private_manifest_digest_required")
    raw = r.read_regular(Path(path), 16384, private=True)
    require(r.sha(raw) == digest, "private_manifest_digest_mismatch")
    return validate_manifest(raw)


def compose_environment(manifest):
    # Revalidate even a direct library call; no ambient Compose variables.
    m = validate_manifest(json.dumps(manifest))
    keys = dict(postgres="CHEZHI_PG_IMAGE", origin="CHEZHI_ORIGIN_IMAGE",
                license_gateway="CHEZHI_LICENSE_GATEWAY_IMAGE",
                admin_gateway="CHEZHI_ADMIN_GATEWAY_IMAGE", private_unix="CHEZHI_PRIVATE_UNIX_IMAGE")
    env = {keys[k]: v for k, v in m["images"].items()}
    env.update(CHEZHI_PG_VOLUME=m["pg_volume"], CHEZHI_LICENSE_HOST=m["hosts"]["license"],
               CHEZHI_ADMIN_HOST=m["hosts"]["admin"], CHEZHI_ORIGIN_INPUTS=m["inputs"]["origin"],
               CHEZHI_GATEWAY_INPUTS=m["inputs"]["license_gateway"],
               CHEZHI_ADMIN_INPUTS=m["inputs"]["admin_gateway"],
               CHEZHI_PRIVATE_PEER_UID=str(m["private_admin"]["peer_uid"]),
               CHEZHI_PRIVATE_PEER_GID=str(m["private_admin"]["peer_gid"]))
    return env


def verify_private_inputs(manifest, *, running=False):
    require(type(running) is bool, "private_input_lifecycle")
    m = validate_manifest(json.dumps(manifest))
    for role in ("origin", "license_gateway"):
        require(p.protected_inputs(role, m["inputs"][role]), "private_input_"+role)
    directory = Path(m["inputs"]["admin_gateway"])
    uid = 65534
    require(p.check_path(directory, uid, True)
            and {item.name for item in directory.iterdir()} == ADMIN_FILES,
            "private_admin_exact_inputs")
    for name in ADMIN_FILES:
        require(p.check_path(directory/name, uid, False), "private_admin_input_permissions")
    for name, limit, field in (("client-ca", 8192, "client_ca_sha256"),
                               ("client-pin", 65, "client_pin_sha256")):
        path = directory/name
        fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid == uid and before.st_gid == uid
                    and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1
                    and 0 < before.st_size <= limit, "private_admin_policy_permissions")
            raw = stream.read(limit+1)
            after = os.fstat(stream.fileno())
            require(len(raw) == before.st_size == after.st_size
                    and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns
                    and os.path.samestat(after, path.lstat()), "private_admin_policy_changed")
        require(r.sha(raw) == m["private_admin"][field], "private_admin_policy_digest")
        if name == "client-pin":
            require(re.fullmatch(rb"[0-9a-f]{64}\n?", raw) and raw.rstrip(b"\n") != b"0"*64,
                    "private_admin_policy_pin")
    # Validate directory ownership and mode only. A stale socket is a HOLD,
    # never a reason to delete it automatically.
    node = Path(SOCKET_DIR)
    info = node.lstat()
    require(node.resolve() == node and stat.S_ISDIR(info.st_mode) and info.st_uid == 65535
            and info.st_gid == m["private_admin"]["peer_gid"] and stat.S_IMODE(info.st_mode) == 0o750,
            "private_socket_directory")
    names = {item.name for item in node.iterdir()}
    if running:
        require(names == {"relay.sock"}, "private_socket_running_inventory")
        sock = (node/"relay.sock").lstat()
        require(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 65535
                and sock.st_gid == m["private_admin"]["peer_gid"]
                and stat.S_IMODE(sock.st_mode) == 0o660 and sock.st_nlink == 1,
                "private_socket_running_permissions")
    else:
        require(not names, "private_socket_preprovisioned_empty")
    return True


def validate_release(raw, commit, sequence):
    data = parse(raw)
    require(exact_keys(data, ("schema", "source_commit", "sequence", "platform", "images", "files"))
            and data["schema"] == RELEASE, "private_release_schema")
    require(exact_keys(data["images"], ROLES), "private_release_roles")
    require((exact_keys(data["files"], FILES) or exact_keys(data["files"], LEGACY_FILES)) and all(r.match(p.HEX, v) for v in data["files"].values()),
            "private_release_files")
    for item in data["images"].values():
        require(exact_keys(item, ("reference", "image_id")) and r.match(p.IMAGE, item["reference"])
                and r.match(r.IMAGE_ID, item["image_id"]), "private_release_image")
    require(len({v["reference"] for v in data["images"].values()}) == len(ROLES)
            and len({v["image_id"] for v in data["images"].values()}) == len(ROLES),
            "private_release_image_alias")
    projected = dict(data, schema=r.SCHEMA,
                     images={k: data["images"][k] for k in r.ROLES},
                     files={k: data["files"][k] for k in r.FILES})
    r.validate(json.dumps(projected), commit, sequence)
    return data


def verify_bundle(raw, signature, key, expected_key, commit, sequence, root):
    r.verify_signature(raw, signature, key, expected_key)
    data = validate_release(raw, commit, sequence)
    require(root.is_dir() and root.resolve() == root and p.canonical_path(str(root)),
            "private_release_root")
    for name in data["files"]:
        limit = 16<<20 if name == HELPER else 1<<20
        require(r.sha(r.read_regular(root/name, limit)) == data["files"][name],
                "private_release_file_digest")
    return data


def verify_local(release, manifest, command):
    m = validate_manifest(json.dumps(manifest))
    require(release.get("schema") == RELEASE and exact_keys(release.get("images"), ROLES),
            "private_local_release_schema")
    # V1 local verifier checks every image in the supplied release, including
    # private_unix, but only compares manifest bindings for V1 roles.
    require(m["images"]["private_unix"] == release["images"]["private_unix"]["reference"],
            "private_local_transport_binding")
    r.verify_local(release, m, command)


def report():
    return {"schema": "chezhi.private.deployment.contract.v2", "state": "contract_candidate",
            "deployment_authorized": False, "production_ready": False,
            "remaining_gates": ["five_role_adoption", "signed_host_helper_binding",
                                "ssh_account_and_host_key_custody", "lifecycle_controller",
                                "database_identity", "explicit_operator_approval"]}
