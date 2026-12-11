#!/usr/bin/env python3
"""Unified read-only cloud deployment entry. No installation or adoption effects."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import compose_plan as plan
import release_trust as trust
import runtime_adoption as adoption
import database_identity as database
import ops_status
import deployment_txn as txn
from compose_plan import Hold, require


def classify(release, manifest, command, *, new_inventory=plan.assess, existing_inventory=adoption.collect):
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
    return mode,result


def inventory_report(mode):
    return {"state":"inventory_verified","mode":mode,
            "remaining_gates":["trusted_database_identity","retained_key_inventory",
                               "admin_access_egress","host_preflight","authorized_mutating_executor",
                               "independent_backup_and_restore","explicit_operator_approval"]}


def assess(release, manifest, command, *, new_inventory=plan.assess, existing_inventory=adoption.collect):
    mode,_=classify(release,manifest,command,new_inventory=new_inventory,
                    existing_inventory=existing_inventory)
    return inventory_report(mode)


def prepare(release,manifest,manifest_sha256,database_sha256,state_dir,command,*,
            host_check=plan.compose_preflight.collect,controller_check=ops_status.report,
            new_inventory=plan.assess,existing_inventory=adoption.collect):
    """Read-only combined preflight, not a lease, approval or mutating executor."""
    require(isinstance(manifest_sha256,str) and plan.HEX.fullmatch(manifest_sha256)
            and isinstance(database_sha256,str) and plan.HEX.fullmatch(database_sha256),
            "deployment_trusted_identity_required")
    mode,observed=classify(release,manifest,command,new_inventory=new_inventory,
                           existing_inventory=existing_inventory)
    host=host_check(command)
    require(host["state"]=="preflight_pass","deployment_host_preflight_hold")
    binding=(manifest["deployment_id"],manifest_sha256)
    day=datetime.now(timezone.utc).date().isoformat()
    controller=controller_check(state_dir,day,expected_binding=binding)
    require(controller["state"] in ("uninitialized","recorded","maintenance"),
            "deployment_controller_hold")
    is_new=mode=="preprovisioned_install_candidate"
    if is_new:
        require(controller["state"]=="uninitialized","deployment_empty_project_with_history")
    else:
        lifecycle=observed["lifecycle"]
        require(lifecycle in ("running","exited"),"deployment_lifecycle_unknown")
        if controller["state"]!="uninitialized":
            require((lifecycle=="running" and controller["state"]=="recorded" and
                     controller["lifecycle"] in ("install_recorded","start_recorded","activation_recorded")) or
                    (lifecycle=="exited" and controller["state"]=="maintenance" and
                     controller["lifecycle"]=="stop_recorded"),"deployment_controller_inventory_mismatch")
    verified=False
    if not is_new and observed["lifecycle"]=="running":
        pg=observed["container_ids"]["postgres"]
        require(adoption.ID.fullmatch(pg),"deployment_db_container_identity")
        # Fixed, read-only SQL, no password discovery, no host or arbitrary query input.
        raw=command(["exec",pg,"psql","-X","-w","-U","chezhi_migrator",
                     "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",database.QUERY])
        database.verify(raw,database_sha256)
        verified=True
    after_mode,after=classify(release,manifest,command,new_inventory=new_inventory,
                              existing_inventory=existing_inventory)
    require(after_mode==mode and after==observed,"deployment_inventory_changed")
    require(controller_check(state_dir,day,expected_binding=binding)==controller,
            "deployment_controller_changed")
    report=inventory_report(mode)
    gates=report["remaining_gates"]
    gates.remove("host_preflight")
    if verified:
        gates.remove("trusted_database_identity")
    if controller["state"]=="uninitialized":
        gates.append("controller_initialization_or_adoption")
    else:
        gates.append("controller_full_lineage_and_exclusive_lock")
    report.update(state="preflight_verified" if verified and controller["state"]!="uninitialized"
                  else "preflight_partial",host_preflight_verified=True,
                  database_identity_verified=verified,controller_state=controller["state"],
                  deployment_authorized=False,production_ready=False)
    return report


def operation_plan(report,operation):
    """Describe a candidate command, never grant authorization or perform it."""
    require(operation in ("install_preprovisioned","start","stop"),"deployment_plan_operation")
    mode=report["mode"]
    controller=report["controller_state"]
    allowed=(operation=="install_preprovisioned" and mode=="preprovisioned_install_candidate"
             and controller=="uninitialized") or (
             mode=="existing_adoption_candidate" and
             ((operation=="start" and controller=="maintenance") or
              (operation=="stop" and controller=="recorded" and report["database_identity_verified"])))
    require(allowed,"deployment_plan_state_mismatch")
    return dict(report,state="operation_plan_only",operation=operation,
                steps=list(txn.PLANS[operation]),deployment_authorized=False,production_ready=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("release","signature","public-key","bundle-root","manifest"):
        p.add_argument("--"+name,required=True,type=Path)
    for name in ("public-key-sha256","source-commit","manifest-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--minimum-sequence",required=True,type=int)
    p.add_argument("--prepare",action="store_true",help="combine read-only host, DB and controller preflight")
    p.add_argument("--operation-plan",choices=("install_preprovisioned","start","stop"),
                   help="show the candidate ordered operation only; no effects")
    p.add_argument("--state-dir")
    p.add_argument("--database-sha256")
    a=p.parse_args()
    if a.operation_plan and not a.prepare:
        p.error("--operation-plan requires --prepare")
    if a.prepare and (not a.state_dir or not a.database_sha256):
        p.error("--prepare requires --state-dir and --database-sha256")
    if not a.prepare and (a.state_dir or a.database_sha256):
        p.error("--state-dir and --database-sha256 require --prepare")
    report={"schema":"chezhi.compose.entry.v1","state":"hold","publisher_signature_verified":False,
            "deployment_authorized":False,"production_ready":False}
    try:
        release=trust.verify_bundle(trust.read_regular(a.release,32768),
                                    trust.read_regular(a.signature,64),trust.read_regular(a.public_key,44),
                                    a.public_key_sha256,a.source_commit,a.minimum_sequence,a.bundle_root)
        report["publisher_signature_verified"]=True
        manifest=plan.read_manifest(str(a.manifest),a.manifest_sha256)
        if a.prepare:
            report.update(prepare(release,manifest,a.manifest_sha256,a.database_sha256,
                                  a.state_dir,plan.compose_preflight.command))
            if a.operation_plan:
                report.update(operation_plan(report,a.operation_plan))
        else:
            report.update(assess(release,manifest,plan.compose_preflight.command))
    except Hold as exc:
        report["state"]="hold"
        code=str(exc)
        report["blocker"]=code if code.isascii() and code.replace("_","").isalnum() and len(code)<=96 else "deployment_check_hold"
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        report["blocker"]="deployment_invalid_inventory_or_io"
    print(json.dumps(report,separators=(",",":")))
    return 0 if report["state"] in ("inventory_verified","preflight_verified") else 1


if __name__=="__main__":
    raise SystemExit(main())
