"""Trusted host integration entry for a signed same-schema application upgrade.

No public mutation CLI. Caller must independently pin both release bundles,
compatibility report, operator/reviewer keys, physical database, custody and
exclusive external writer fence. A caller cannot derive expected pins from a
permit. Capture/restore and gateway observations remain reviewed host hooks.
"""
import copy
from pathlib import Path

import cloud_command as common
import cloud_upgrade_adapter as driver
import compose_plan as plan
import deployment_txn as txn
import host_custody as custody
import release_trust as trust
import upgrade_contract as contract
import upgrade_switch as switch
from compose_plan import require,exact_keys


BUNDLE_FIELDS=("raw","signature","key","expected_key","expected_commit","minimum_sequence","root")


def execute_upgrade(*,state_dir,transaction_id,previous_transaction_id,
                    old_manifest_path,new_manifest_path,old_manifest_sha256,new_manifest_sha256,
                    old_release_args,new_release_args,compat_raw,compat_signature,compat_key,compat_key_pin,
                    compatibility_report_sha256,retained_keys_sha256,host_sha256,database_sha256,system_id,
                    old_ids,operator_raw,operator_signature,operator_key,operator_key_pin,
                    review_key,review_key_pin,verify_custody,fence_check,pair_capture,pair_context,
                    restore_check,gateway_check,activation_proofs=None,resume=False):
    """Bind signed release data to the exact driver and recheck before effects.

    verify_custody independently verifies the operation-specific host evidence
    (including backup custody, retained keys and approved private ingress);
    fence_check checks a continuously held external writer/control fence.
    This API is for reviewed integration code, not arbitrary JSON callbacks.
    """
    require(type(resume) is bool and all(callable(x) for x in (verify_custody,fence_check,
                pair_capture,pair_context,restore_check,gateway_check)),"upgrade_command_required_checks")
    require(exact_keys(old_release_args,BUNDLE_FIELDS) and exact_keys(new_release_args,BUNDLE_FIELDS),
            "upgrade_command_bundle_fields")
    old_args=copy.deepcopy(old_release_args)
    new_args=copy.deepcopy(new_release_args)
    publisher_pins={old_args["expected_key"],new_args["expected_key"]}
    require(len({operator_key_pin,review_key_pin,compat_key_pin})==3
            and not publisher_pins.intersection({operator_key_pin,review_key_pin,compat_key_pin})
            and isinstance(review_key,bytes) and trust.sha(review_key)==review_key_pin,
            "upgrade_command_separate_trust_keys")
    require(all(txn.match(plan.HEX,x) and x!="0"*64 for x in
                (host_sha256,database_sha256,retained_keys_sha256,compatibility_report_sha256,
                 old_manifest_sha256,new_manifest_sha256)) and custody.valid_system_id(system_id),
            "upgrade_command_trust_pins")
    command=common.local_command
    observed=custody.observe_host(command)
    require(observed["host_sha256"]==host_sha256,"upgrade_command_host_mismatch")

    def read_candidate():
        prepared=contract.prepare(old_manifest_path=old_manifest_path,new_manifest_path=new_manifest_path,
                    old_manifest_sha256=old_manifest_sha256,new_manifest_sha256=new_manifest_sha256,
                    old_release_args=old_args,new_release_args=new_args,compat_raw=compat_raw,
                    compat_signature=compat_signature,compat_key=compat_key,compat_key_pin=compat_key_pin,
                    database_sha256=database_sha256,retained_keys_sha256=retained_keys_sha256,
                    compatibility_report_sha256=compatibility_report_sha256,command=command)
        old=plan.read_manifest(str(old_manifest_path),old_manifest_sha256)
        new=plan.read_manifest(str(new_manifest_path),new_manifest_sha256)
        old_release=trust.verify_bundle(**old_args)
        new_release=trust.verify_bundle(**new_args)
        # Reject changed Compose contract before downtime rather than at switch.
        switch.check_configs(Path(new_args["root"])/"migration/linux",old_release,new_release)
        return prepared,old,new,old_release,new_release

    snapshot=read_candidate()
    prepared,old,new,old_release,new_release=snapshot
    transition=dict(old_release_sha256=trust.sha(old_args["raw"]),new_release_sha256=trust.sha(new_args["raw"]),
                    new_manifest_sha256=new_manifest_sha256,old_sequence=old_release["sequence"],
                    new_sequence=new_release["sequence"],compatibility_sha256=prepared["compatibility_sha256"])
    txn.validate_upgrade_transition(transition,old_manifest_sha256)
    expected=dict(host_sha256=host_sha256,database_sha256=database_sha256,system_identifier=system_id,
                  deployment_id=old["deployment_id"],transaction_id=transaction_id,
                  previous_transaction_id=previous_transaction_id,old_manifest_sha256=old_manifest_sha256,
                  old_ids=copy.deepcopy(old_ids),transition=transition)

    def fence():
        return custody.observe_host(command)==observed and fence_check() is True

    def candidate_check(context):
        require(context==expected and fence(),"upgrade_command_context_changed")
        require(read_candidate()==snapshot,"upgrade_command_candidate_changed")
        require(verify_custody(copy.deepcopy(expected)) is True,"upgrade_command_custody_hold")
        return fence()

    def prior_check(journal,record):
        common.verify_lineage(journal,record,expected["old_ids"],database_sha256,system_id,
                (transaction_id,expected["deployment_id"],old_manifest_sha256),
                activation_proofs=activation_proofs,review_key=review_key,review_key_pin=review_key_pin,
                host_sha256=host_sha256,release_pin=(transition["old_sequence"],transition["old_release_sha256"]),
                upgrade_predecessor=True)
        return True

    adapter=driver.CloudUpgrade(expected,old,new,old_release,new_release,new_args["root"],command,
                    candidate_check=candidate_check,fence_check=fence,prior_check=prior_check,
                    pair_capture=pair_capture,pair_context=pair_context,restore_check=restore_check,
                    gateway_check=gateway_check)
    return driver.execute(str(state_dir),operator_raw,operator_signature,operator_key,operator_key_pin,
                          expected,adapter,resume=resume)
