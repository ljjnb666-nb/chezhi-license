#!/usr/bin/env python3
"""Conservative same-schema application upgrade gate; no mutation authorization.

Release and compatibility evidence are independently pinned. The existing
controller does not yet rotate upgrade transactions. These checks are used
by a future reviewed adapter, never as permission to overwrite a database.
"""
import json
from pathlib import Path
import time

import compose_plan as plan
import release_trust as trust
import runtime_adoption as adoption
import deployment_txn as txn
import upgrade_backup_gate as backup
from offline_pg_identity import observe_clean_cluster
from compose_plan import require, Hold, exact_keys, unique_object

SCHEMA="chezhi.compose.upgrade-compatibility.v1"
APP_ROLES=("origin","license_gateway","admin_gateway")
DIGEST_FIELDS=("old_release_sha256","new_release_sha256","old_manifest_sha256",
               "new_manifest_sha256","database_sha256","retained_keys_sha256",
               "compatibility_report_sha256")
FIELDS=("schema","deployment_id",*DIGEST_FIELDS,"schema_version","postgres_major",
        "mode","issued_at","expires_at")
MAX_LIFETIME=86400
STEPS=txn.PLANS["upgrade"]


def verify_compatibility(raw,signature,key,key_pin,expected,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192,"upgrade_compatibility_size")
    trust.verify_signature(raw,signature,key,key_pin)
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("upgrade_compatibility_json") from None
    require(exact_keys(data,FIELDS) and data["schema"]==SCHEMA,
            "upgrade_compatibility_contract")
    require(exact_keys(expected,("deployment_id",*DIGEST_FIELDS)) and
            all(data[k]==expected[k] for k in expected),"upgrade_compatibility_binding")
    require(txn.match(plan.IDENTITY,data["deployment_id"]) and
            all(txn.match(plan.HEX,data[k]) and data[k]!="0"*64 for k in DIGEST_FIELDS),
            "upgrade_compatibility_identity")
    require(type(data["schema_version"]) is int and data["schema_version"]==12
            and type(data["postgres_major"]) is int and data["postgres_major"]==18
            and data["mode"]=="same-schema-app-only","upgrade_compatibility_mode")
    issued,expires=data["issued_at"],data["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=MAX_LIFETIME,
            "upgrade_compatibility_expired")
    return trust.sha(raw)


def verify_transition(old_manifest,new_manifest,old_release,new_release):
    """Allow only application image changes, not storage, keys or PG changes."""
    old=plan.validate(json.dumps(old_manifest))
    new=plan.validate(json.dumps(new_manifest))
    require(all(old[k]==new[k] for k in old if k!="images"),
            "upgrade_deployment_contract_changed")
    require(type(old_release["sequence"]) is int and type(new_release["sequence"]) is int
            and new_release["sequence"]>old_release["sequence"]
            and new_release["source_commit"]!=old_release["source_commit"],"upgrade_release_not_forward")
    for manifest,release in ((old,old_release),(new,new_release)):
        require(set(release["images"])==set(trust.ROLES) and
                all(manifest["images"][role]==release["images"][role]["reference"]
                    for role in plan.SERVICES),"upgrade_release_manifest_mismatch")
    for role in ("postgres","paired_backup","paired_rehearsal"):
        require(old_release["images"][role]==new_release["images"][role],
                "upgrade_database_or_backup_image_changed")
    changed=[]
    for role in APP_ROLES:
        a,b=old_release["images"][role],new_release["images"][role]
        # A repository digest changing with the same config ID alone is not a
        # meaningful new app version. Never accept a changed ID under one ref.
        require((a["reference"]==b["reference"])==(a["image_id"]==b["image_id"]),
                "upgrade_inconsistent_image_identity")
        if a!=b:
            changed.append(role)
    require(bool(changed),"upgrade_no_application_change")
    return changed


def prepare(*,old_manifest_path,new_manifest_path,old_manifest_sha256,new_manifest_sha256,
            old_release_args,new_release_args,compat_raw,compat_signature,compat_key,compat_key_pin,
            database_sha256,retained_keys_sha256,compatibility_report_sha256,command,now=None):
    """Verify both signed bundles and locally available images before downtime.

    Each release args dict follows release_trust.verify_bundle. The trusted
    report digest must come from independently reviewed compatibility evidence.
    This does not execute or prove the review, backups or external fencing.
    """
    require(compat_key_pin not in (old_release_args["expected_key"],new_release_args["expected_key"]),
            "upgrade_independent_review_key")
    old=plan.read_manifest(str(old_manifest_path),old_manifest_sha256)
    new=plan.read_manifest(str(new_manifest_path),new_manifest_sha256)
    old_release=trust.verify_bundle(**old_release_args)
    new_release=trust.verify_bundle(**new_release_args)
    changed=verify_transition(old,new,old_release,new_release)
    expected=dict(deployment_id=old["deployment_id"],
                  old_release_sha256=trust.sha(old_release_args["raw"]),
                  new_release_sha256=trust.sha(new_release_args["raw"]),
                  old_manifest_sha256=old_manifest_sha256,new_manifest_sha256=new_manifest_sha256,
                  database_sha256=database_sha256,retained_keys_sha256=retained_keys_sha256,
                  compatibility_report_sha256=compatibility_report_sha256)
    receipt=verify_compatibility(compat_raw,compat_signature,compat_key,compat_key_pin,
                                 expected,int(time.time()) if now is None else now)
    trust.verify_local(old_release,old,command)
    trust.verify_local(new_release,new,command)
    return {"state":"upgrade_candidate_verified","binding":expected,
            "changed_roles":changed,"compatibility_sha256":receipt,
            "database_volume_preserved":True,"deployment_authorized":False,
            "production_ready":False}


def rollback_policy(record):
    """Conservative point of no return, including a pending start intent.

    This returns a policy, not an effect. A completed or uncertain candidate
    start forbids automatic rollback/restore even if health later fails.
    """
    txn.validate(record)
    require(record["operation"]=="upgrade","upgrade_policy_operation")
    acknowledged=len(record["receipts"])
    possible=acknowledged+(record["phase"]=="pending")
    # Once any candidate service might start, preserve newer data. Starting
    # PostgreSQL is deliberately the conservative barrier (before origin).
    if possible>STEPS.index("start_database"):
        state="forward_recovery_only"
    elif record["phase"]=="pending":
        state="reconcile_before_decision"
    elif acknowledged>STEPS.index("switch_runtime"):
        state="offline_switchback_review_only"
    else:
        state="cancel_or_resume_review_only"
    return {"state":state,"automatic_rollback":False,"restore_over_live_data":False,
            "deployment_authorized":False,"production_ready":False}


def verify_switch_boundary(journal,binding,*,old_manifest,old_release,old_ids,
                           system_id,pair_root,pair_id,pair_sha256,frozen_at,now,
                           command,fence_check,restore_check,owner=65535):
    """Check actual stopped old stack and fresh local pair at pending switch.

    Requires the exact locked upgrade intent and the already acknowledged
    backup receipt. Independent restore/fence checks must still be supplied.
    No container removal, recreation, restore or manifest change occurs here.
    """
    require(journal.live,"upgrade_switch_lock")
    record=journal.bound(*binding)
    require(record["operation"]=="upgrade" and record["phase"]=="pending" and
            len(record["receipts"])==STEPS.index("switch_runtime"),
            "upgrade_switch_boundary")
    require(binding[1]==old_manifest["deployment_id"],"upgrade_switch_deployment")
    require(fence_check() is True,"upgrade_switch_external_fence")
    trust.verify_local(old_release,old_manifest,command)
    def inventory():
        found=adoption.collect(old_manifest,command,allow_partial=True)
        require(found["container_ids"]==old_ids and found["image_ids"]==
                {r:old_release["images"][r.replace("-","_")]["image_id"] for r in adoption.ROLES},
                "upgrade_switch_old_inventory")
        require(all(s=="exited" for s in found["states"].values()),"upgrade_switch_writers")
        return found["states"]
    observed=observe_clean_cluster(old_manifest["pg_volume"],old_release["images"]["postgres"]["image_id"],
                  inventory,lambda args,**_:command(args),deployment_id=binding[1])
    require(observed==system_id,"upgrade_switch_database_changed")
    result=backup.verify(Path(pair_root),pair_id,pair_sha256,binding,system_id,observed,
                         frozen_at,now,owner=owner)
    # The exact fresh pair evidence is the contract for this upgrade step.
    previous=record["receipts"][STEPS.index("verify_paired_backup")]
    require(previous["evidence_sha256"]==result["evidence_sha256"],"upgrade_switch_pair_receipt")
    require(restore_check(pair_sha256) is True and fence_check() is True,
            "upgrade_switch_external_evidence")
    inventory()
    require(journal.bound(*binding)==record,"upgrade_switch_journal_changed")
    return {"state":"offline_switch_gate_verified","pair_evidence_sha256":result["evidence_sha256"],
            "deployment_authorized":False,"production_ready":False}
