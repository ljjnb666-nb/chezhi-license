"""Offline same-schema application container replacement primitive.

Only called by a reviewed locked upgrade adapter after durable switch intent,
independent authorization, fresh pair/restore and exclusive writer fencing.
No production CLI, upgrade rotation, automatic rollback or database mutation.
"""
import hashlib
import json
from pathlib import Path
import subprocess

import compose_plan as plan
import deployment_txn as txn
import runtime_adoption as adoption
import release_trust as trust
import upgrade_contract as contract
from cloud_install_adapter import COMPOSE_FILES, compose_environment
from offline_pg_identity import observe_clean_cluster
from compose_plan import require

APP_ROLES=adoption.ROLES[1:]


def switch_args(roles):
    require(isinstance(roles,tuple) and roles and
            roles==tuple(r for r in APP_ROLES if r in roles),"upgrade_switch_roles")
    # No dependency replacement/start, no build/pull, no volume renewal.
    return ["up","--no-start","--no-deps","--no-build","--pull","never","--force-recreate",*roles]


def switch_command(root,roles):
    require(root.is_absolute() and root.resolve()==root,"upgrade_switch_bundle_scope")
    return ["docker","--host","unix:///var/run/docker.sock","compose","-p",plan.PROJECT,
            "--env-file","/dev/null","-f",str(root/COMPOSE_FILES[0]),
            "-f",str(root/COMPOSE_FILES[1]),"--profile","runtime","--profile","admin",
            *switch_args(roles)]


def check_configs(root,old_release,new_release):
    for name in COMPOSE_FILES:
        path="migration/linux/"+name
        require(old_release["files"][path]==new_release["files"][path]==
                trust.sha(trust.read_regular(root/name,1<<20)),"upgrade_switch_compose_changed")


def verify_replacement(old_ids,result,roles,expected_images):
    switch_args(roles)
    require(set(old_ids)==set(adoption.ROLES) and set(result["container_ids"])==set(old_ids)
            and set(result["states"])==set(old_ids) and result["image_ids"]==expected_images,
            "upgrade_switch_inventory")
    ids=result["container_ids"]
    require(len(set(ids.values()))==len(adoption.ROLES)
            and all(txn.match(adoption.ID,cid) for cid in ids.values()),"upgrade_switch_ids")
    for role in adoption.ROLES:
        if role in roles:
            require(ids[role] not in old_ids.values() and result["states"][role]=="created",
                    "upgrade_switch_candidate_not_new_or_stopped")
        else:
            require(ids[role]==old_ids[role] and result["states"][role]=="exited",
                    "upgrade_switch_unchanged_container")
    return ids


def run_switch(root,roles,manifest,old_release,new_release):
    check_configs(root,old_release,new_release)
    try:
        p=subprocess.run(switch_command(root,roles),cwd=root,env=compose_environment(manifest),
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         check=False,timeout=120)
    except (OSError,subprocess.SubprocessError):
        return False
    return p.returncode==0


def pending_switch(journal,binding):
    require(journal.live,"upgrade_switch_lock")
    record=journal.bound(*binding)
    require(record["operation"]=="upgrade" and record["phase"]=="pending" and
            len(record["receipts"])==contract.STEPS.index("switch_runtime"),"upgrade_switch_boundary")
    return record


def switched_inventory(manifest,release,old_ids,roles,command):
    expected={role:release["images"][role.replace("-","_")]["image_id"] for role in adoption.ROLES}
    result=adoption.collect(manifest,command,allow_partial=True,allow_upgrade_created=True)
    return verify_replacement(old_ids,result,roles,expected)


def apply_switch(journal,binding,*,old_manifest,new_manifest,old_release,new_release,
                 old_ids,new_manifest_sha256,system_id,pair_root,pair_id,pair_sha256,
                 frozen_at,now,bundle_root,command,fence_check,restore_check,authorization_check,
                 candidate_check,owner=65535):
    """One bounded effect. Uncertain results are never replayed by this function's caller.

    The reviewed caller must use Journal.advance exactly once and
    Journal.reconcile with observe_switch after a lost acknowledgement.
    The authorization and candidate checks must verify independent pins.
    """
    record=pending_switch(journal,binding)
    require(txn.match(plan.HEX,new_manifest_sha256) and new_manifest_sha256!=binding[2],
            "upgrade_switch_manifest_binding")
    require(authorization_check() is True and candidate_check() is True,"upgrade_switch_authorization")
    roles=tuple(r.replace("_","-") for r in contract.verify_transition(
        old_manifest,new_manifest,old_release,new_release))
    root=Path(bundle_root)/"migration/linux"
    check_configs(root,old_release,new_release)
    trust.verify_local(new_release,new_manifest,command)
    contract.verify_switch_boundary(journal,binding,old_manifest=old_manifest,old_release=old_release,
             old_ids=old_ids,system_id=system_id,pair_root=pair_root,pair_id=pair_id,
             pair_sha256=pair_sha256,frozen_at=frozen_at,now=now,command=command,
             fence_check=fence_check,restore_check=restore_check,owner=owner)
    require(journal.bound(*binding)==record and fence_check() is True and authorization_check() is True,
            "upgrade_switch_context_changed")
    require(run_switch(root,roles,new_manifest,old_release,new_release),"upgrade_switch_effect_unconfirmed")


def observe_switch(journal,binding,*,old_manifest,new_manifest,old_release,new_release,old_ids,
                   new_manifest_sha256,system_id,command,fence_check,authorization_check,candidate_check):
    """Observe exact complete stopped replacement; never execute another switch."""
    record=pending_switch(journal,binding)
    require(txn.match(plan.HEX,new_manifest_sha256) and new_manifest_sha256!=binding[2],
            "upgrade_switch_manifest_binding")
    require(authorization_check() is True and candidate_check() is True and fence_check() is True,
            "upgrade_switch_observation_hold")
    roles=tuple(r.replace("_","-") for r in contract.verify_transition(
        old_manifest,new_manifest,old_release,new_release))
    trust.verify_local(new_release,new_manifest,command)
    ids=switched_inventory(new_manifest,new_release,old_ids,roles,command)
    def inventory():
        require(switched_inventory(new_manifest,new_release,old_ids,roles,command)==ids,
                "upgrade_switch_inventory_changed")
        # The created candidates have never started; treat as offline only
        # after their exact created state and zero StartedAt are verified.
        return dict.fromkeys(adoption.ROLES,"exited")
    observed=observe_clean_cluster(new_manifest["pg_volume"],new_release["images"]["postgres"]["image_id"],
                  inventory,lambda args,**_:command(args),deployment_id=binding[1])
    require(observed==system_id and journal.bound(*binding)==record and fence_check() is True,
            "upgrade_switch_observed_identity")
    pair=record["receipts"][contract.STEPS.index("verify_paired_backup")]["evidence_sha256"]
    raw=json.dumps([binding,"switch_runtime",new_manifest_sha256,old_ids,ids,system_id,pair],
                   sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(raw).hexdigest()
