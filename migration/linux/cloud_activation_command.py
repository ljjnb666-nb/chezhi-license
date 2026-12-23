"""Observation-only signed activation of a completed cloud upgrade.

No Docker mutations, restore, migration or automatic rollback. A reviewed
host caller supplies independent publisher/reviewer pins and live custody,
gateway and fence checks. Completion review is not a fresh lifecycle permit.
"""
import copy
import time

import cloud_command as common
import cloud_upgrade_command as upgrade_command
import compose_plan as plan
import deployment_txn as txn
import database_identity as database
import host_custody as custody
import release_trust as trust
import runtime_adoption as adoption
import upgrade_lineage as lineage
from compose_plan import require,exact_keys


def activate(*,state_dir,upgrade_id,activation_id,manifest_path,manifest_sha256,
             release_args,completion_raw,completion_signature,review_key,review_key_pin,
             host_sha256,database_sha256,system_id,container_ids,old_ids,
             verify_custody,fence_check,gateway_check,activation_proofs=None):
    """Verify the exact new release and old/new history before publishing activation.

    The caller must retain the independent completion proof durably for later
    lifecycle operations. The proof binds all upgrade receipts. Additionally
    independently recompute the adapter receipts and verify actual live health.
    The maintenance fence must remain held throughout the locked handoff.
    """
    require(all(callable(x) for x in (verify_custody,fence_check,gateway_check)),
            "activation_required_checks")
    require(exact_keys(release_args,upgrade_command.BUNDLE_FIELDS),
            "activation_bundle_fields")
    args=copy.deepcopy(release_args)
    require(review_key_pin!=args["expected_key"] and isinstance(review_key,bytes)
            and trust.sha(review_key)==review_key_pin,"activation_independent_key")
    require(all(txn.match(plan.HEX,x) and x!="0"*64 for x in
                (manifest_sha256,host_sha256,database_sha256))
            and all(txn.match(plan.IDENTITY,x) for x in (upgrade_id,activation_id))
            and upgrade_id!=activation_id and custody.valid_system_id(system_id),
            "activation_identity")
    require(lineage.valid_ids(old_ids) and lineage.valid_ids(container_ids),
            "activation_container_ids")
    ids,previous_ids=dict(container_ids),dict(old_ids)
    proofs=dict(activation_proofs or {})
    require(activation_id not in proofs or proofs[activation_id]==(completion_raw,completion_signature),
            "activation_conflicting_proof")
    proofs[activation_id]=(completion_raw,completion_signature)
    command=common.local_command
    observed=custody.observe_host(command)
    require(observed["host_sha256"]==host_sha256,"activation_host_mismatch")
    manifest=plan.read_manifest(str(manifest_path),manifest_sha256)
    release=trust.verify_bundle(**args)
    release_pin=(release["sequence"],trust.sha(args["raw"]))
    dep=manifest["deployment_id"]

    def live_check():
        require(custody.observe_host(command)==observed and fence_check() is True,
                "activation_fence_hold")
        require(plan.read_manifest(str(manifest_path),manifest_sha256)==manifest
                and trust.verify_bundle(**args)==release,"activation_release_changed")
        trust.verify_local(release,manifest,command)
        found=adoption.collect(manifest,command,allow_partial=True)
        expected_images={r:release["images"][r.replace("-","_")]["image_id"] for r in adoption.ROLES}
        require(found["container_ids"]==ids and found["image_ids"]==expected_images
                and found["states"]==dict.fromkeys(adoption.ROLES,"running"),
                "activation_inventory")
        raw=command(["exec",ids["postgres"],"psql","-X","-w","-U","chezhi_migrator",
                     "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",database.QUERY])
        require(database.verify(raw,database_sha256)["system_identifier"]==system_id,
                "activation_database_identity")
        require(command(["exec",ids["origin"],"/chezhi-server","health-probe"]) is not None
                and command(["exec",ids["origin"],"/chezhi-server","db-check","--runtime"]) is not None
                and gateway_check(dict(ids)) is True,"activation_health")
        require(adoption.collect(manifest,command,allow_partial=True)==found
                and custody.observe_host(command)==observed and fence_check() is True,
                "activation_inventory_changed")

    def proposed(upgrade):
        return txn.validate(dict(schema=txn.SCHEMA,transaction_id=activation_id,
            deployment_id=dep,manifest_sha256=manifest_sha256,operation="activate_upgrade",
            phase="committed",previous_transaction_id=upgrade_id,
            receipts=[dict(step="verify_active_release",evidence_sha256=txn.record_digest(
                [upgrade,activation_id,manifest_sha256,trust.sha(completion_raw)]))]))

    with txn.locked(str(state_dir)) as journal:
        current=journal.read()
        require(current is not None,"activation_controller_missing")
        replay=current["transaction_id"]==activation_id
        upgrade=txn.archive_record(journal.directory,upgrade_id) if replay else current
        require(upgrade is not None and upgrade["transaction_id"]==upgrade_id
                and upgrade["operation"]=="upgrade" and upgrade["phase"]=="committed"
                and upgrade["deployment_id"]==dep and "upgrade_transition" in upgrade,
                "activation_upgrade_binding")

        def verify(record):
            require(record==upgrade,"activation_record_changed")
            candidate=proposed(record)
            evidence=lineage.verify(completion_raw,completion_signature,review_key,review_key_pin,
                    activation=candidate,upgrade=record,ids=ids,db_digest=database_sha256,
                    system_id=system_id,host_sha256=host_sha256,release_pin=release_pin)
            require(evidence["old_ids"]==previous_ids,"activation_old_ids")
            transition=record["upgrade_transition"]
            binding=(upgrade_id,dep,record["manifest_sha256"])
            steps=txn.PLANS["upgrade"]
            switch_index=steps.index("switch_runtime")
            for i,item in enumerate(record["receipts"]):
                if item["step"] in ("verify_paired_backup","switch_runtime"):
                    # The signed review covers the pair; lineage.verify
                    # independently checks its binding to the switch receipt.
                    continue
                expected=txn.record_digest([binding,item["step"],previous_ids if i<switch_index else ids,
                                            database_sha256,system_id,transition])
                require(item["evidence_sha256"]==expected,"activation_upgrade_receipt")
            prior=txn.archive_record(journal.directory,record["previous_transaction_id"])
            require(txn.predecessor_matches(prior,record),"activation_predecessor")
            if replay:
                require(current==candidate,"activation_replay_changed")
                common.verify_lineage(journal,current,ids,database_sha256,system_id,
                      (activation_id,dep,manifest_sha256),activation_proofs=proofs,
                      review_key=review_key,review_key_pin=review_key_pin,
                      host_sha256=host_sha256,release_pin=release_pin)
            else:
                common.verify_lineage(journal,prior,previous_ids,database_sha256,system_id,
                      binding,activation_proofs=proofs,review_key=review_key,review_key_pin=review_key_pin,
                      host_sha256=host_sha256,release_pin=(transition["old_sequence"],transition["old_release_sha256"]),
                      upgrade_predecessor=True)
            context=dict(host_sha256=host_sha256,boot_sha256=observed["boot_sha256"],
                         deployment_id=dep,upgrade_id=upgrade_id,activation_id=activation_id,
                         manifest_sha256=manifest_sha256,release_sha256=release_pin[1],
                         database_sha256=database_sha256,system_identifier=system_id,
                         completion_sha256=trust.sha(completion_raw))
            require(verify_custody(copy.deepcopy(context)) is True,"activation_custody_hold")
            live_check()
            require(journal.read()==current,"activation_controller_changed")
            return trust.sha(completion_raw)

        return journal.activate_upgrade(upgrade_id,activation_id,dep,manifest_sha256,verify=verify)
