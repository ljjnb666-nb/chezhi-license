#!/usr/bin/env python3
"""Unified read-only cloud deployment entry. No installation or adoption effects."""
import argparse
import json
from pathlib import Path

import compose_plan as plan
import release_trust as trust
import runtime_adoption as adoption
from compose_plan import Hold, require


def assess(release, manifest, command, *, new_inventory=plan.assess, existing_inventory=adoption.collect):
    # Always verify publisher-selected immutable images before classification.
    trust.verify_local(release,manifest,command)
    raw=command(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT])
    require(isinstance(raw,str),"deployment_project_inventory_unavailable")
    if not raw:
        result=new_inventory(manifest,command)
        require(result["state"]=="inventory_pass","deployment_initial_inventory_hold")
        # This path is for a pre-provisioned external PG18 volume only.
        mode="preprovisioned_install_candidate"
    else:
        ids=raw.splitlines()
        require(len(ids)==4 and len(set(ids))==4 and all(adoption.ID.fullmatch(i) for i in ids),
                "deployment_partial_or_foreign_stack")
        result=existing_inventory(manifest,command)
        require(result["state"]=="structure_verified","deployment_existing_inventory_hold")
        require(set(result["container_ids"].values())==set(ids),"deployment_container_set_changed")
        mode="existing_adoption_candidate"
    return {"state":"inventory_verified","mode":mode,
            "remaining_gates":["trusted_database_identity","retained_key_inventory",
                               "admin_access_egress","host_preflight","authorized_mutating_executor",
                               "independent_backup_and_restore","explicit_operator_approval"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("release","signature","public-key","bundle-root","manifest"):
        p.add_argument("--"+name,required=True,type=Path)
    for name in ("public-key-sha256","source-commit","manifest-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--minimum-sequence",required=True,type=int)
    a=p.parse_args()
    report={"schema":"chezhi.compose.entry.v1","state":"hold","publisher_signature_verified":False,
            "deployment_authorized":False,"production_ready":False}
    try:
        release=trust.verify_bundle(trust.read_regular(a.release,32768),
                                    trust.read_regular(a.signature,64),trust.read_regular(a.public_key,44),
                                    a.public_key_sha256,a.source_commit,a.minimum_sequence,a.bundle_root)
        report["publisher_signature_verified"]=True
        manifest=plan.read_manifest(str(a.manifest),a.manifest_sha256)
        report.update(assess(release,manifest,plan.compose_preflight.command))
    except (Hold,OSError,ValueError,TypeError,KeyError,AttributeError):
        pass
    print(json.dumps(report,separators=(",",":")))
    return 0 if report["state"]=="inventory_verified" else 1


if __name__=="__main__":
    raise SystemExit(main())
