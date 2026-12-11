"""V2 same-schema application-only upgrade and conservative rollback contract.

No production switch executor or automatic rollback. Both releases and the
compatibility evidence must be independently verified by a reviewed caller.
The dedicated SSH policy and installed helper remain unchanged in this scope.
"""
import json

import private_deployment_contract as v
import private_runtime_adoption as adoption
import deployment_txn as txn
import upgrade_contract as legacy
import release_trust as trust
from compose_plan import require

APP_ROLES=("origin","license_gateway","admin_gateway")
FIXED_ROLES=("postgres","private_unix","paired_backup","paired_rehearsal")
FIXED_FILES=("migration/linux/compose.runtime-candidate.yml",
             "migration/linux/compose.private-admin-candidate.yml",v.HELPER)
STEPS=txn.PLANS["upgrade"]


def transition(old_manifest,new_manifest,old_release,new_release):
    old=v.validate_manifest(json.dumps(old_manifest))
    new=v.validate_manifest(json.dumps(new_manifest))
    require(all(old[k]==new[k] for k in old if k!="images"),
            "private_upgrade_deployment_changed")
    for m,r in ((old,old_release),(new,new_release)):
        require(v.validate_release(json.dumps(r),r["source_commit"],r["sequence"])==r,
                "private_upgrade_release_contract")
        require(all(m["images"][role]==r["images"][role]["reference"] for role in v.SERVICES),
                "private_upgrade_manifest_release")
    require(new_release["sequence"]>old_release["sequence"]
            and new_release["source_commit"]!=old_release["source_commit"],
            "private_upgrade_not_forward")
    require(all(old_release["images"][role]==new_release["images"][role] for role in FIXED_ROLES),
            "private_upgrade_fixed_image")
    require(all(old_release["files"][name]==new_release["files"][name] for name in FIXED_FILES),
            "private_upgrade_fixed_file")
    changed=[]
    for role in APP_ROLES:
        a,b=old_release["images"][role],new_release["images"][role]
        require((a["reference"]==b["reference"])==(a["image_id"]==b["image_id"]),
                "private_upgrade_image_identity")
        if a!=b:
            changed.append(role.replace("_","-"))
    require(bool(changed),"private_upgrade_no_application_change")
    return tuple(changed)


def switch_args(roles):
    allowed=tuple(r.replace("_","-") for r in APP_ROLES)
    require(isinstance(roles,tuple) and roles and roles==tuple(r for r in allowed if r in roles),
            "private_upgrade_switch_roles")
    return ["up","--no-start","--no-deps","--no-build","--pull","never","--force-recreate",*roles]


def verify_replacement(old_ids,report,roles,expected_images):
    switch_args(roles)
    ids=report["container_ids"]
    states=report["states"]
    require(set(ids)==set(states)==set(old_ids)==set(adoption.ROLES)
            and report["image_ids"]==expected_images
            and len(set(ids.values()))==len(adoption.ROLES)
            and all(txn.match(adoption.a.ID,cid) for cid in ids.values()),
            "private_upgrade_replacement_inventory")
    for role in adoption.ROLES:
        if role in roles:
            require(ids[role] not in old_ids.values() and states[role]=="created",
                    "private_upgrade_replacement_not_fresh")
        else:
            require(ids[role]==old_ids[role] and states[role]=="exited",
                    "private_upgrade_unchanged_role")
    return ids


def rollback_policy(record):
    # Existing journal's pending start_database is deliberately the point
    # of no return, earlier than any application write.
    return legacy.rollback_policy(record)
