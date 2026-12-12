"""First monitored upgrade activation. No Docker effects or pin mutation.

An independently reviewed activation commits the new manifest to the existing
journal. The old installation and upgrade permits are historical evidence only.
The caller must independently retain both signed profiles, approval evidence
and enforce the actual host/DB/backup/fence boundary. No production CLI.
"""
import copy

import monitored_upgrade as upgrade
import monitored_operation as operations
import monitored_manifest as m
import private_activation as proof
import private_upgrade_driver as driver
import deployment_txn as txn
import cloud_controller_publish as controller
import cloud_runtime_publish as runtime
from compose_plan import require, exact_keys, HEX, IDENTITY

def verify_lineage(journal,activation,record,raw,sig,*,old,new,transition,
                   expected,anchor,install_permit,upgrade_permit,operator_key,
                   operator_pin,review_key,review_pin,ids,review_report_sha256):
    require(exact_keys(expected,driver.CONTEXT) and expected["transition"]==transition
            and expected["old_manifest_sha256"]==old.manifest_sha256
            and expected["host_sha256"]==old.data["host_sha256"]
            and expected["deployment_id"]==old.base["deployment_id"]
            and m.nonzero(HEX,expected["database_sha256"])
            and m.nonzero(HEX,review_report_sha256),"monitored_activation_context")
    require(record["transaction_id"]==expected["transaction_id"]
            and record.get("previous_transaction_id")==expected["previous_transaction_id"]
            and record["manifest_sha256"]==old.manifest_sha256
            and record.get("upgrade_transition")==transition,
            "monitored_activation_upgrade_context")
    prior_ctx=dict(host_sha256=expected["host_sha256"],release_sha256=transition["old_release_sha256"],
        database_sha256=expected["database_sha256"],manifest_sha256=old.manifest_sha256,
        deployment_id=expected["deployment_id"],transaction_id=anchor,
        previous_transaction_id=None,operation="install_preprovisioned")
    operations.verify_anchor_permit(old,prior_ctx,anchor,operator_key,operator_pin,install_permit)
    permit_raw,permit_sig=upgrade_permit
    require(isinstance(permit_raw,bytes) and 0<len(permit_raw)<=8192,
            "monitored_activation_upgrade_permit_size")
    permit=m.v.parse(permit_raw)
    # Historical verification is deliberately not live execution authority.
    require(isinstance(permit,dict),"monitored_activation_upgrade_permit")
    driver.verify(permit_raw,permit_sig,operator_key,operator_pin,expected,permit.get("issued_at"))
    data=proof.verify_proof(raw,sig,review_key,review_pin,activation,record,
        ids=ids,images=new.images,db_digest=expected["database_sha256"],
        host=expected["host_sha256"],release=transition["new_release_sha256"])
    require(data["old_ids"]==expected["old_ids"] and data["old_images"]==old.images
            and data["system_identifier"]==expected["system_identifier"]
            and data["review_report_sha256"]==review_report_sha256,
            "monitored_activation_review_binding")
    prior=txn.archive_record(journal.directory,record["previous_transaction_id"])
    require(prior is not None and txn.predecessor_matches(prior,record)
            and prior["operation"] in txn.RUNNING_OPERATIONS,
            "monitored_activation_predecessor")
    require(operations.verify_history(journal,prior,old,prior_ctx,expected["old_ids"],anchor) is True,
            "monitored_activation_install_lineage")
    return data

def activate(state_dir,raw,sig,*,old_review,new_review,compatibility_sha256,
             expected,activation_id,anchor,install_permit,upgrade_permit,operator_key,
             ids,review_report_sha256,observe_inventory,live_check,
             directory_check=m.verify_directories):
    old_review,new_review=dict(old_review),dict(new_review)
    expected,ids=copy.deepcopy(expected),dict(ids)
    old,new,t,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    review_key,review_pin=new_review["key"],new_review["review_pin"]
    operator_pin=old_review["operator_pin"]
    require(exact_keys(expected,driver.CONTEXT) and m.nonzero(IDENTITY,activation_id)
            and activation_id not in (anchor,expected["transaction_id"],expected["previous_transaction_id"])
            and all(callable(x) for x in (observe_inventory,live_check,directory_check)),
            "monitored_activation_parameters")
    with txn.locked(state_dir) as journal:
        current=journal.read()
        require(current is not None,"monitored_activation_missing")
        uid=expected["transaction_id"]
        replay=current["transaction_id"]==activation_id
        record=txn.archive_record(journal.directory,uid) if replay else current
        require(record is not None and record["operation"]=="upgrade"
                and record["phase"]=="committed" and record["transaction_id"]==uid,
                "monitored_activation_committed_upgrade")
        proposed=dict(schema=txn.SCHEMA,transaction_id=activation_id,
            deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256,
            operation="activate_upgrade",phase="committed",previous_transaction_id=uid,
            receipts=[dict(step="verify_active_release",evidence_sha256=txn.record_digest(
                [record,activation_id,new.manifest_sha256,m.trust.sha(raw)]))])
        def verify(observed):
            require(observed==record and journal.read()==current,
                    "monitored_activation_record_changed")
            require(upgrade.transition(old_review,new_review,compatibility_sha256)[:3]==(old,new,t)
                    and directory_check() is True,"monitored_activation_live_profiles")
            data=verify_lineage(journal,proposed,observed,raw,sig,old=old,new=new,transition=t,
                expected=expected,anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
                operator_key=operator_key,operator_pin=operator_pin,review_key=review_key,review_pin=review_pin,
                ids=ids,review_report_sha256=review_report_sha256)
            report=m.verify_inventory(new,*observe_inventory())
            require(report["lifecycle"]=="running" and report["container_ids"]==ids,
                    "monitored_activation_running_target")
            candidate=upgrade.pin_candidate(old,new,expected["old_ids"],report,observed)
            require(live_check(copy.deepcopy(data),copy.deepcopy(candidate)) is True
                    and m.verify_inventory(new,*observe_inventory())==report
                    and journal.read()==current,"monitored_activation_live_hold")
            return m.trust.sha(raw)
        return journal.activate_upgrade(uid,activation_id,new.base["deployment_id"],
                                        new.manifest_sha256,verify=verify)

def verify_publisher_pins(profile,ids,*,node_file,controller_file,runtime_file):
    """Read-only gate for new lifecycle callers after independent activation.

    Existing publishers fail closed when the two pin files disagree. The
    node identifier remains unchanged. No provision, repair or auto-rotation.
    Callers must also verify the active journal and hold the external fence.
    """
    expected=dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256)
    runtime_expected=dict(expected,ids=dict(ids),images=profile.images)
    for _ in range(2):
        require(controller.resources.node_id(node_file)==profile.data["node_id"]
                and controller.binding(controller_file)==expected
                and runtime.read_pin(runtime_file)==runtime_expected,
                "monitored_activation_publisher_pins")
    return True


def observe_handoff(old,new,old_ids,new_ids,*,node_file,controller_file,runtime_file):
    """Classify only an observed, stable prefix of a runtime-first pin handoff.

    Profiles and container IDs must already be independently verified against
    signed activation and live inventory. The caller must hold the external
    fence and suspend/drain both publishers. This is not an authorization,
    durable recovery receipt, or permission to resume publication. No writes.
    """
    old_c=dict(deployment_id=old.base["deployment_id"],manifest_sha256=old.manifest_sha256)
    new_c=dict(deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256)
    require(old_c["deployment_id"]==new_c["deployment_id"] and old_c!=new_c
            and old.data["node_id"]==new.data["node_id"],"monitored_handoff_identity")
    old_r=runtime.validate(dict(old_c,ids=dict(old_ids),images=old.images))
    new_r=runtime.validate(dict(new_c,ids=dict(new_ids),images=new.images))
    require(all(new_ids[r] not in old_ids.values() if old.images[r]!=new.images[r]
                else new_ids[r]==old_ids[r] for r in runtime.ROLES),
            "monitored_handoff_container_lineage")
    def read():
        require(controller.resources.node_id(node_file)==old.data["node_id"],
                "monitored_handoff_node")
        c=controller.binding(controller_file)
        r=runtime.read_pin(runtime_file)
        if c==old_c and r==old_r:
            return "old"
        if c==old_c and r==new_r:
            return "runtime_replaced"
        if c==new_c and r==new_r:
            return "new"
        require(False,"monitored_handoff_unexpected_pair")
    before=read()
    require(read()==before,"monitored_handoff_changed")
    return before
