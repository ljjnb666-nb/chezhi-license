"""Unified authorized cloud execution entry, library only.

The reviewed host integrator must independently obtain host/DB/backup/retained
key evidence and hold an external writer fence. No environment flag, test
key or user-supplied approval alone establishes these obligations.
"""
import copy
from pathlib import Path
import subprocess

import compose_plan as plan
import release_trust as trust
import deployment_txn as txn
import operation_authorization as auth
import cloud_install_adapter as install
import cloud_lifecycle_adapter as lifecycle
import runtime_adoption as adoption
import host_custody as custody
import upgrade_lineage as lineage
from offline_pg_identity import observe_clean_cluster
from compose_plan import require

MAX_HISTORY=4096


def local_command(args):
    """Bounded local Docker runner for the fixed reviewed adapters."""
    timeout=55 if args[0] in ("start","stop") else 30 if args[0] in ("run","exec") else 10
    try:
        p=subprocess.run(["docker","--host","unix:///var/run/docker.sock",*args],
                         env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         timeout=timeout,check=True)
        return p.stdout.decode("utf-8").strip() if len(p.stdout)<=262144 else None
    except (OSError,UnicodeError,subprocess.SubprocessError):
        return None


def verify_lineage(journal,record,ids,db_digest,system_id,binding,*,
                   activation_proofs=None,review_key=None,review_key_pin=None,
                   host_sha256=None,release_pin=None,upgrade_predecessor=False):
    """Walk the actual locked controller archive to the initial install.

    Verify every recorded receipt, not just the most recent one. This is local
    journal integrity under trusted custody, not a signature over history.
    """
    require(journal.live and record is not None and type(upgrade_predecessor) is bool,
            "cloud_command_lineage_record")
    current=journal.read()
    # Only the exact committed, archived predecessor of the current upgrade
    # can be checked instead of the live record. Never accept arbitrary history.
    if current!=record:
        require(upgrade_predecessor and current is not None and current["operation"]=="upgrade"
                and current.get("previous_transaction_id")==record["transaction_id"]
                and record["phase"]=="committed" and txn.predecessor_matches(record,current)
                and txn.archive_record(journal.directory,record["transaction_id"])==record,
                "cloud_command_lineage_record")
    seen=set()
    manifest=binding[2]
    ids=dict(ids)
    proofs=activation_proofs or {}
    require(isinstance(proofs,dict) and len(proofs)<=MAX_HISTORY,"cloud_command_activation_proofs")
    floor=txn.release_floor(journal.directory,record)
    require(floor is None or floor==release_pin,"cloud_command_active_release_floor")
    expected_release=release_pin
    while True:
        txn.validate(record)
        tid=record["transaction_id"]
        require(tid not in seen and len(seen)<MAX_HISTORY and
                (record["deployment_id"],record["manifest_sha256"])==(binding[1],manifest),
                "cloud_command_lineage_binding")
        seen.add(tid)
        ctx=(tid,binding[1],manifest)
        op=record["operation"]
        if op=="activate_upgrade":
            prior=record["previous_transaction_id"]
            upgrade=txn.archive_record(journal.directory,prior)
            require(upgrade is not None and txn.predecessor_matches(upgrade,record),
                    "cloud_command_upgrade_predecessor")
            require(prior not in seen and len(seen)<MAX_HISTORY,"cloud_command_upgrade_cycle")
            seen.add(prior)
            proof=proofs.get(tid)
            require(isinstance(proof,tuple) and len(proof)==2,"cloud_command_activation_proof_missing")
            evidence=lineage.verify(proof[0],proof[1],review_key,review_key_pin,
                      activation=record,upgrade=upgrade,ids=ids,db_digest=db_digest,
                      system_id=system_id,host_sha256=host_sha256,release_pin=expected_release)
            ids=evidence["old_ids"]
            manifest=upgrade["manifest_sha256"]
            transition=upgrade["upgrade_transition"]
            expected_release=(transition["old_sequence"],transition["old_release_sha256"])
            previous=txn.archive_record(journal.directory,upgrade["previous_transaction_id"])
            require(txn.predecessor_matches(previous,upgrade),"cloud_command_upgrade_source_missing")
            record=previous
            continue
        if op==install.OP:
            require(record["phase"]=="committed" and "previous_transaction_id" not in record,
                    "cloud_command_install_root")
            for i,item in enumerate(record["receipts"]):
                prefix={role:ids[role] for role in install.boundary(i+1)}
                require(item["evidence_sha256"]==install.digest([ctx,item["step"],prefix,db_digest]),
                        "cloud_command_install_receipt")
            return tid
        require(op in lifecycle.STEPS,"cloud_command_lineage_operation")
        for item in record["receipts"]:
            require(item["evidence_sha256"]==lifecycle.digest([ctx,item["step"],ids,db_digest,system_id]),
                    "cloud_command_lifecycle_receipt")
        previous=record.get("previous_transaction_id")
        require(previous is not None,"cloud_command_lineage_missing")
        old=txn.archive_record(journal.directory,previous)
        require(old is not None and txn.allowed_transition(old["operation"],op),
                "cloud_command_lineage_transition")
        record=old


def execute_operation(*,operation,transaction_id,previous_transaction_id,
                      state_dir,manifest_path,manifest_sha256,bundle_root,
                      release_raw,release_signature,release_key,release_key_pin,
                      source_commit,minimum_sequence,operator_raw,operator_signature,
                      operator_key,operator_key_pin,host_sha256,database_sha256,
                      custody_raw,custody_signature,custody_key,custody_key_pin,custody_evidence,
                      host_identity,verify_custody,fence_check,preprovisioned_check,gateway_check,
                      system_id,container_ids=None,resume=False,activation_proofs=None):
    """One execution path for install/start/stop; explicit authorization required.

    host_identity returns a separately observed trusted host digest.
    verify_custody confirms independently verified backup/restore, retained keys
    and approved private ingress for this exact deployment. fence_check must
    verify an independently held external writer/host-control fence, not
    merely repeat the permit. Neither callback has a permissive default.
    The caller is reviewed trusted code, not arbitrary untrusted CLI input.
    """
    require(operation in auth.SUPPORTED,"cloud_command_operation")
    require(all(callable(x) for x in (host_identity,verify_custody,fence_check,
                                    preprovisioned_check,gateway_check)),"cloud_command_required_checks")
    require(txn.match(plan.HEX,host_sha256) and txn.match(plan.HEX,database_sha256),
            "cloud_command_trust_pins")
    require(len({operator_key_pin,release_key_pin,custody_key_pin})==3,
            "cloud_command_separate_trust_keys")
    require(custody.valid_system_id(system_id),"cloud_command_system_id")
    evidence=copy.deepcopy(custody_evidence)
    observed_host=custody.observe_host(local_command)
    require(observed_host["host_sha256"]==host_sha256,"cloud_command_local_host_mismatch")
    root=Path(bundle_root)
    manifest=plan.read_manifest(str(manifest_path),manifest_sha256)
    release=trust.verify_bundle(release_raw,release_signature,release_key,release_key_pin,
                               source_commit,minimum_sequence,root)
    binding=(transaction_id,manifest["deployment_id"],manifest_sha256)
    expected=dict(host_sha256=host_sha256,release_sha256=trust.sha(release_raw),
                  database_sha256=database_sha256,manifest_sha256=manifest_sha256,
                  deployment_id=binding[1],transaction_id=transaction_id,
                  previous_transaction_id=previous_transaction_id,operation=operation)

    def verify(permit):
        require(all(permit[k]==expected[k] for k in auth.CONTEXT),"cloud_command_permit_context")
        require(host_identity()==host_sha256 and custody.observe_host(local_command)==observed_host,
                "cloud_command_host_changed")
        custody.verify(custody_raw,custody_signature,custody_key,custody_key_pin,
                       expected,observed_host["boot_sha256"],system_id,evidence)
        require(plan.read_manifest(str(manifest_path),manifest_sha256)==manifest,
                "cloud_command_manifest_changed")
        require(trust.verify_bundle(release_raw,release_signature,release_key,release_key_pin,
                  source_commit,minimum_sequence,root)==release,"cloud_command_release_changed")
        require(verify_custody(copy.deepcopy(expected)) is True,"cloud_command_custody_hold")
        return True

    def fence():
        return (host_identity()==host_sha256 and custody.observe_host(local_command)==observed_host
                and fence_check() is True)

    if operation==install.OP:
        require(container_ids is None,"cloud_command_install_existing_ids")
        def offline_baseline():
            require(preprovisioned_check() is True and fence(),"cloud_command_offline_custody")
            found=observe_clean_cluster(manifest["pg_volume"],release["images"]["postgres"]["image_id"],
                       lambda:adapter.stage(()),lambda args,**_:local_command(args),
                       deployment_id=binding[1],preprovisioned=True)
            require(found==system_id,"cloud_command_offline_system_id")
            return fence()
        adapter=install.CloudInstall(manifest,release,binding,database_sha256,root,local_command,
                    trust_check=verify,fence_check=fence,preprovisioned_check=offline_baseline,
                    gateway_check=gateway_check)
        locked_context=None
    else:
        require(isinstance(container_ids,dict),"cloud_command_container_pins")
        ids=dict(container_ids)
        validated=[]
        def locked_context(journal,permit,record):
            verify_lineage(journal,record,ids,database_sha256,system_id,binding,
                           activation_proofs=activation_proofs,review_key=custody_key,
                           review_key_pin=custody_key_pin,host_sha256=host_sha256,
                           release_pin=(release["sequence"],expected["release_sha256"]))
            validated[:]=[copy.deepcopy(record)]
        adapter=lifecycle.CloudLifecycle(manifest,release,binding,operation,ids,database_sha256,
                    system_id,local_command,trust_check=verify,fence_check=fence,
                    lineage_check=lambda record:validated==[record],gateway_check=gateway_check)

    def checked_context(permit,record):
        # For fresh operations, ensure the actual local host is suitable.
        # A stop or recovery must not be blocked merely by low free capacity.
        if operation in (install.OP,"start") and not resume and (
                record is None or record["transaction_id"]!=transaction_id):
            require(plan.compose_preflight.collect(local_command)["state"]=="preflight_pass",
                    "cloud_command_host_preflight")
        adapter.check_context(permit,record)

    def guarded_apply(step,ctx):
        require(verify(expected),"cloud_command_context_hold")
        adapter.apply(step,ctx)

    return auth.execute(str(state_dir),operator_raw,operator_signature,operator_key,operator_key_pin,
                        expected,check_context=checked_context,apply=guarded_apply,
                        observe=adapter.observe,resume=resume,locked_context=locked_context)
