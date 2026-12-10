#!/usr/bin/env python3
"""Local host identity and independently signed custody receipt.

A host digest is a local continuity observation, not hardware attestation.
A signed custody receipt authenticates a reviewer's statement and independently
pinned evidence digests, not the truth of a remote backup or external fence.
The reviewed live checks in cloud_command remain mandatory.
"""
import hashlib
import json
from pathlib import Path
import re
import time

from compose_plan import Hold, require, exact_keys, unique_object, HEX
import operation_authorization as auth
import release_trust as trust
import deployment_txn as txn

SCHEMA="chezhi.compose.custody.v1"
EVIDENCE=("backup_pair_sha256","restore_report_sha256","retained_keys_sha256",
          "private_ingress_report_sha256","external_fence_report_sha256","database_baseline_sha256")
FIELDS=("schema",*auth.CONTEXT,"boot_sha256","system_identifier","evidence","issued_at","expires_at")
MAX_LIFETIME=900
MACHINE=re.compile(r"[0-9a-f]{32}")
BOOT=re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DAEMON=re.compile(r"[A-Za-z0-9][A-Za-z0-9:-]{15,127}")


def valid_system_id(value):
    return isinstance(value,str) and re.fullmatch(r"[1-9][0-9]{9,19}",value) and int(value)<2**64


def digest(parts):
    return hashlib.sha256(json.dumps(parts,separators=(",",":")).encode()).hexdigest()


def identity(machine,daemon,boot):
    require(txn.match(MACHINE,machine) and machine!="0"*32 and txn.match(DAEMON,daemon)
            and txn.match(BOOT,boot) and boot!="00000000-0000-0000-0000-000000000000",
            "host_identity_unavailable")
    host=digest(["chezhi.host.v1",machine,daemon])
    return {"host_sha256":host,"boot_sha256":digest(["chezhi.boot.v1",host,boot])}


def read_id(path):
    with Path(path).open("rb") as stream:
        raw=stream.read(129)
    require(len(raw)<=128,"host_identity_size")
    try:
        return raw.decode("ascii").strip()
    except UnicodeError:
        raise Hold("host_identity_encoding") from None


def observe_host(command):
    try:
        machine=read_id("/etc/machine-id")
        boot=read_id("/proc/sys/kernel/random/boot_id")
        daemon=command(["info","--format","{{.ID}}"])
        result=identity(machine,daemon,boot)
        require(read_id("/etc/machine-id")==machine and
                read_id("/proc/sys/kernel/random/boot_id")==boot,"host_identity_changed")
        return result
    except OSError:
        raise Hold("host_identity_unavailable") from None


def verify(raw,signature,key,key_pin,expected,boot_sha256,system_id,evidence,now=None):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192,"custody_size")
    trust.verify_signature(raw,signature,key,key_pin)
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("custody_json") from None
    require(exact_keys(data,FIELDS) and data["schema"]==SCHEMA,"custody_contract")
    require(exact_keys(expected,auth.CONTEXT) and all(data[k]==expected[k] for k in auth.CONTEXT),
            "custody_operation_binding")
    require(txn.match(HEX,boot_sha256) and data["boot_sha256"]==boot_sha256
            and valid_system_id(system_id) and data["system_identifier"]==system_id,
            "custody_host_or_database_binding")
    require(exact_keys(evidence,EVIDENCE) and all(txn.match(HEX,v) and v!="0"*64 for v in evidence.values())
            and data["evidence"]==evidence,"custody_evidence_binding")
    require(evidence["database_baseline_sha256"]==expected["database_sha256"],
            "custody_database_baseline")
    issued,expires=data["issued_at"],data["expires_at"]
    now=int(time.time()) if now is None else now
    require(type(issued) is int and type(expires) is int and type(now) is int and
            0<issued<=now<expires<2**63 and expires-issued<=MAX_LIFETIME,"custody_expired_or_future")
    return {"state":"custody_signature_verified","evidence_sha256":trust.sha(raw),
            "external_fence_verified":False,"restore_verified":False,"production_ready":False}


if __name__=="__main__":
    import compose_preflight
    try:
        print(json.dumps(observe_host(compose_preflight.command),separators=(",",":")))
    except (Hold,OSError,ValueError):
        print('{"state":"hold"}')
        raise SystemExit(1)
