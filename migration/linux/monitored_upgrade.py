"""Signed monitored application-only upgrade bridge, no activation or pin writes.

The first monitored upgrade starts at a genuine signed fresh-install anchor.
No legacy adoption, gateway-only upgrade, host-controller file changes,
or post-activation lifecycle authorization is admitted in this scope.
"""
import copy
import time
import monitored_manifest as m
import monitored_operation as operations
import private_upgrade as legacy
import private_upgrade_driver as driver
import deployment_txn as txn
import operation_authorization as auth
from compose_plan import require, exact_keys, HEX

def transition(old_review,new_review,compatibility_sha256):
    # Independent approved digests and unchanged authorities; no trust
    # discovered from a manifest or operation permit.
    require(all(old_review[k]==new_review[k] for k in
                ("review_pin","publisher_pin","operator_pin","custody_pin","expected_host")),
            "monitored_upgrade_authorities")
    old,new=m.verify(**old_review),m.verify(**new_review)
    od,nd=old.data,new.data
    require(od["scope"]==m.SCOPE and nd["scope"]==m.UPGRADE_SCOPE
            and nd["previous_manifest_sha256"]==old.manifest_sha256
            and od["node_id"]==nd["node_id"] and od["host_sha256"]==nd["host_sha256"]
            and m.nonzero(HEX,compatibility_sha256),"monitored_upgrade_profile")
    a,b=m.v.parse(old.release_raw),m.v.parse(new.release_raw)
    # The root controller and both publishers are not hot-upgraded by
    # this operation. Every signed host-side file stays byte-identical.
    require(a["files"]==b["files"],"monitored_upgrade_host_files_changed")
    changed=legacy.transition(old.base,new.base,a,b)
    # Origin embeds the manifest pin in its environment. Requiring a new
    # origin image keeps the existing strict replacement/receipt semantics.
    require("origin" in changed,"monitored_upgrade_origin_required")
    t=dict(old_release_sha256=od["release_sha256"],new_release_sha256=nd["release_sha256"],
           new_manifest_sha256=new.manifest_sha256,compatibility_sha256=compatibility_sha256,
           old_sequence=a["sequence"],new_sequence=b["sequence"])
    txn.validate_upgrade_transition(t,old.manifest_sha256)
    return old,new,t,changed

def execute(state_dir,raw,sig,key,operator_pin,expected,*,old_review,new_review,
            compatibility_sha256,anchor,install_permit,observe_inventory,render,
            action,switch,live_trust,healthy,no_writers,pair_capture,pair_observe,
            directory_check=m.verify_directories,resume=False,clock=lambda:int(time.time()),
            before_begin=None,isolation_check=None):
    """Only reviewed host callbacks may issue real commands; never a public CLI.

    Caller must hold the external writer/Compose fence across this invocation,
    independently verify same-schema compatibility and pair evidence, and keep
    the OLD publisher pins until separately authorized activation. This bridge
    does not grant a production operation or change monitoring files.
    """
    expected=copy.deepcopy(expected)
    old_review,new_review=dict(old_review),dict(new_review)
    old,new,t,changed=transition(old_review,new_review,compatibility_sha256)
    require(old_review["operator_pin"]==operator_pin and exact_keys(expected,driver.CONTEXT)
            and expected["transition"]==t and expected["old_manifest_sha256"]==old.manifest_sha256
            and expected["deployment_id"]==old.base["deployment_id"]
            and expected["host_sha256"]==old.data["host_sha256"],"monitored_upgrade_context")
    prior_ctx=dict(host_sha256=expected["host_sha256"],release_sha256=t["old_release_sha256"],
        database_sha256=expected["database_sha256"],manifest_sha256=old.manifest_sha256,
        deployment_id=expected["deployment_id"],transaction_id=anchor,
        previous_transaction_id=None,operation="install_preprovisioned")
    operations.verify_anchor_permit(old,prior_ctx,anchor,key,operator_pin,install_permit)
    require(all(callable(x) for x in (observe_inventory,render,action,switch,live_trust,healthy,
                no_writers,pair_capture,pair_observe,directory_check)),"monitored_upgrade_callbacks")
    def live(ctx):
        require(ctx==expected and transition(old_review,new_review,compatibility_sha256)==(old,new,t,changed)
                and directory_check() is True and live_trust(copy.deepcopy(ctx),old,new) is True,
                "monitored_upgrade_live_trust")
        for profile in (old,new):
            require(m.verify_release_directories(profile) is True,"monitored_upgrade_release_directories")
            base,rendered=render(profile)
            require(m.verify_rendered(profile,base,rendered) is True,"monitored_upgrade_render")
        return True
    def snapshot(after):
        require(type(after) is bool,"monitored_upgrade_observation_scope")
        profile=new if after else old
        containers,network=observe_inventory(profile)
        return m.verify_inventory(profile,containers,network,allow_partial=True,allow_upgrade_created=after)
    def prior_check(journal,record):
        require(record["phase"]=="committed" and record["operation"] in txn.RUNNING_OPERATIONS,
                "monitored_upgrade_prior_running")
        return operations.verify_history(journal,record,old,prior_ctx,expected["old_ids"],anchor)
    def guarded_switch(args):
        require(args==legacy.switch_args(changed),"monitored_upgrade_switch_args")
        switch(new,list(args))
    adapter=driver.Adapter(expected,old.base,new.base,m.v.parse(old.release_raw),m.v.parse(new.release_raw),
        snapshot=snapshot,action=action,switch=guarded_switch,verify_trust=live,prior_check=prior_check,
        healthy=healthy,no_writers=no_writers,pair_capture=pair_capture,pair_observe=pair_observe)
    return driver.execute(state_dir,raw,sig,key,operator_pin,expected,adapter,
        publisher_pin=old_review["publisher_pin"],custody_pin=old_review["custody_pin"],resume=resume,clock=clock,
        before_begin=before_begin,isolation_check=isolation_check)

def pin_candidate(old,new,old_ids,report,transition_record):
    """Observation-only target pin proposal; not permission to publish.
    
    Requires full running target inventory and an actual committed upgrade
    record. Activation proof and root custody are separate mandatory gates.
    Never writes files or marks a release active.
    """
    txn.validate(transition_record)
    require(transition_record["phase"]=="committed" and transition_record["operation"]=="upgrade"
            and transition_record["manifest_sha256"]==old.manifest_sha256
            and transition_record["deployment_id"]==new.base["deployment_id"]
            and transition_record["upgrade_transition"]["new_manifest_sha256"]==new.manifest_sha256,
            "monitored_upgrade_pin_record")
    require(report["lifecycle"]=="running" and report["monitored_manifest_sha256"]==new.manifest_sha256
            and report["image_ids"]==new.images,"monitored_upgrade_pin_inventory")
    ids=report["container_ids"]
    roles=driver.ROLES
    require(exact_keys(old_ids,roles) and exact_keys(ids,roles) and len(set(ids.values()))==len(roles)
            and all(txn.match(driver.adoption.a.ID,x) for x in (*old_ids.values(),*ids.values())),
            "monitored_upgrade_pin_ids")
    require(all(ids[r] not in old_ids.values() if old.images[r]!=new.images[r]
                else ids[r]==old_ids[r] for r in roles),"monitored_upgrade_pin_lineage")
    controller=dict(deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256)
    return dict(controller=controller,runtime=dict(controller,ids=dict(ids),images=new.images),
                activation_required=True,publication_authorized=False)
