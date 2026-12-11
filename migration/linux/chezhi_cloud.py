#!/usr/bin/env python3
"""Unified Linux cloud controller candidate CLI and reviewed dispatch API.

CLI supports read-only status, signed preflight and plan. Mutating commands
are reserved and fail closed until a reviewed real-host integration supplies
independent custody, live fencing and restore verification. No hook loading,
shell strings, implicit approval, Docker context override or secret output.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import cloud_command
import cloud_upgrade_command
import cloud_activation_command
import compose_plan as plan
import deployment_entry as entry
import deployment_txn as txn
import ops_status
import release_trust as trust
from compose_plan import Hold, exact_keys, require, unique_object

SCHEMA="chezhi.cloud.config.v1"
FIELDS=("schema","state_dir","bundle_root","manifest","manifest_sha256",
        "database_sha256","release","signature","public_key","public_key_sha256",
        "source_commit","minimum_sequence")
PATHS=("state_dir","bundle_root","manifest","release","signature","public_key")
OPERATIONS=("install","start","stop","upgrade","activate","resume")
PLANS={"install":"install_preprovisioned","start":"start","stop":"stop",
       "upgrade":"upgrade","activate":"activate_upgrade"}


def load_config(path,expected_sha):
    """The digest must be independently provisioned by the trusted operator."""
    require(txn.match(plan.HEX,expected_sha) and expected_sha!="0"*64,
            "cloud_cli_config_pin")
    raw=trust.read_regular(Path(path),16384,private=True)
    require(trust.sha(raw)==expected_sha,"cloud_cli_config_digest")
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("cloud_cli_config_json") from None
    require(exact_keys(data,FIELDS) and data["schema"]==SCHEMA,"cloud_cli_config_fields")
    require(all(plan.canonical_path(data[k]) for k in PATHS),"cloud_cli_config_paths")
    require(all(txn.match(plan.HEX,data[k]) and data[k]!="0"*64 for k in
                ("manifest_sha256","database_sha256","public_key_sha256"))
            and txn.match(trust.COMMIT,data["source_commit"])
            and type(data["minimum_sequence"]) is int
            and 1<=data["minimum_sequence"]<2**63,"cloud_cli_config_identity")
    require(len({data[k] for k in PATHS})==len(PATHS),"cloud_cli_config_path_alias")
    return data


def verify_release(config):
    release=trust.verify_bundle(trust.read_regular(Path(config["release"]),32768),
            trust.read_regular(Path(config["signature"]),64),
            trust.read_regular(Path(config["public_key"]),44),
            config["public_key_sha256"],config["source_commit"],config["minimum_sequence"],
            Path(config["bundle_root"]))
    manifest=plan.read_manifest(config["manifest"],config["manifest_sha256"])
    return release,manifest


def report(config,action,operation=None):
    """Read-only commands. No effects and no proof of production readiness."""
    require(action in ("status","preflight","plan"),"cloud_cli_readonly_action")
    today=datetime.now(timezone.utc).date().isoformat()
    # Status is journal-only, usable even when images are unavailable.
    if action=="status":
        return ops_status.report(config["state_dir"],today)
    release,manifest=verify_release(config)
    data=entry.prepare(release,manifest,config["manifest_sha256"],config["database_sha256"],
                       config["state_dir"],cloud_command.local_command)
    if action=="plan":
        require(operation in PLANS,"cloud_cli_plan_operation")
        if operation in ("install","start","stop"):
            data=entry.operation_plan(data,PLANS[operation])
        else:
            # A running/healthy source alone never proves upgrade eligibility.
            data=dict(data,state="operation_plan_only",operation=PLANS[operation],
                      steps=list(txn.PLANS[PLANS[operation]]),
                      remaining_gates=list(data["remaining_gates"])+[
                          "independent_upgrade_or_completion_evidence"])
    return data


def dispatch_reviewed(operation,arguments,*,resume=False):
    """Library API for explicitly reviewed integration code, NOT CLI JSON.

    Arguments must include the independent callbacks and all trust pins
    required by the existing signed command APIs. No defaults for evidence.
    There is no dynamic import, arbitrary callable name or shell dispatch.
    """
    require(type(resume) is bool and isinstance(arguments,dict),"cloud_cli_dispatch_args")
    require(operation in PLANS and "operation" not in arguments
            and "resume" not in arguments,"cloud_cli_dispatch_operation")
    if operation in ("install","start","stop"):
        return cloud_command.execute_operation(operation=PLANS[operation],resume=resume,**arguments)
    if operation=="upgrade":
        return cloud_upgrade_command.execute_upgrade(resume=resume,**arguments)
    require(not resume,"cloud_cli_activation_observation_only")
    return cloud_activation_command.activate(**arguments)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--config-sha256",required=True)
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("status",help="read-only controller status")
    sub.add_parser("preflight",help="verify signed release and local inventory")
    sub.add_parser("plan",help="show ordered steps; never execute").add_argument("operation",choices=tuple(PLANS))
    for operation in OPERATIONS:
        sub.add_parser(operation,help="reserved until reviewed host integration")
    a=p.parse_args(argv)
    result=dict(schema="chezhi.cloud.cli.v1",state="hold",
                deployment_authorized=False,production_ready=False)
    try:
        config=load_config(a.config,a.config_sha256)
        if a.action in OPERATIONS:
            # Do not create journal directories, acquire mutation locks or
            # contact Docker on unintegrated mutating CLI requests.
            result["blocker"]="reviewed_host_integration_required"
        else:
            data=report(config,a.action,getattr(a,"operation",None))
            result.update(data,schema="chezhi.cloud.cli.v1",
                          deployment_authorized=False,production_ready=False)
    except (Hold,OSError,ValueError,TypeError,KeyError,AttributeError):
        # Never expose paths, raw subprocess output or caller input.
        result=dict(schema="chezhi.cloud.cli.v1",state="hold",blocker="configuration_or_preflight_hold",
                    deployment_authorized=False,production_ready=False)
    print(json.dumps(result,separators=(",",":")))
    return 0 if result["state"] in ("recorded","maintenance","preflight_verified","operation_plan_only") else 1


if __name__=="__main__":
    raise SystemExit(main())
