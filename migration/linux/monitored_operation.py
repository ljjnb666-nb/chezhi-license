"""Reviewed same-profile monitored start/stop; no upgrade or production CLI.

Requires the original signed install permit, independent approved profile and
live host/DB/fence callbacks. No synthetic stop anchor or activation fallback.
"""
import copy
import time

import deployment_txn as txn
import monitored_manifest as m
import operation_authorization as auth
import private_install as install
import private_lifecycle_adapter as lifecycle
from compose_plan import require, exact_keys, IDENTITY, HEX

def verify_anchor_permit(profile,expected,anchor,operator_key,operator_pin,install_permit):
    require(isinstance(anchor,str) and m.nonzero(IDENTITY,anchor),"monitored_operation_anchor_id")
    raw,sig=install_permit
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"monitored_operation_anchor_size")
    # The timestamp is signed. Verify at the historical issuance time only;
    # this permit is evidence, never authority to run a present operation.
    data=m.v.parse(raw)
    ctx=dict(expected,transaction_id=anchor,previous_transaction_id=None,operation=install.OP)
    m.install_context(profile,ctx)
    return auth.verify(raw,sig,operator_key,operator_pin,ctx,data.get("issued_at"))

def verify_history(journal,record,profile,expected,ids,anchor,*,activation_check=None):
    seen=set()
    while True:
        require(record is not None,"monitored_operation_history_missing")
        txn.validate(record)
        tid=record["transaction_id"]
        require(tid not in seen and len(seen)<4096 and
                record["manifest_sha256"]==profile.manifest_sha256 and
                record["deployment_id"]==profile.base["deployment_id"],
                "monitored_operation_history_binding")
        seen.add(tid)
        if record["operation"]=="activate_upgrade":
            require(profile.data["scope"]==m.UPGRADE_SCOPE and callable(activation_check)
                    and activation_check(journal,record) is True,"monitored_operation_activation_anchor")
            return True
        if record["operation"]==install.OP:
            require(profile.data["scope"]==m.SCOPE and tid==anchor,"monitored_operation_wrong_anchor")
            return install.verify_anchor(record,ids,profile.images,
                        expected["database_sha256"],expected["release_sha256"])
        require(record["operation"] in lifecycle.POST,"monitored_operation_history_type")
        b=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        for item in record["receipts"]:
            require(item["evidence_sha256"]==lifecycle.digest(["chezhi.private.lifecycle.v2",
                b,record["operation"],item["step"],ids,profile.images,expected["database_sha256"]]),
                "monitored_operation_history_receipt")
        prior=record.get("previous_transaction_id")
        require(prior is not None,"monitored_operation_install_anchor_required")
        prev=txn.archive_record(journal.directory,prior)
        require(prev is not None and txn.predecessor_matches(prev,record),"monitored_operation_history_predecessor")
        record=prev

def execute(state_dir,raw,sig,key,operator_pin,expected,*,review,anchor,install_permit,
            ids,observe_inventory,action,observe_boundary,live_trust,
            directory_check=m.verify_directories,resume=False,clock=lambda:int(time.time()),activation_check=None):
    review=dict(review)
    expected=copy.deepcopy(expected)
    ids=dict(ids)
    require(review["operator_pin"]==operator_pin and exact_keys(expected,auth.CONTEXT)
            and expected["operation"] in lifecycle.POST and
            m.nonzero(IDENTITY,expected["previous_transaction_id"]) and
            m.nonzero(IDENTITY,expected["transaction_id"]) and
            m.nonzero(HEX,expected["database_sha256"]),"monitored_operation_context")
    profile=m.verify(**review)
    d=profile.data
    require(expected["manifest_sha256"]==profile.manifest_sha256 and
            expected["host_sha256"]==d["host_sha256"] and expected["release_sha256"]==d["release_sha256"]
            and expected["deployment_id"]==profile.base["deployment_id"],
            "monitored_operation_profile")
    if activation_check is None:
        verify_anchor_permit(profile,expected,anchor,key,operator_pin,install_permit)
    else:
        require(profile.data["scope"]==m.UPGRADE_SCOPE and callable(activation_check),
                "monitored_operation_activation_scope")
    permit=auth.verify(raw,sig,key,operator_pin,expected,clock())
    require(all(callable(x) for x in (observe_inventory,action,observe_boundary,live_trust,directory_check)),
            "monitored_operation_callbacks")
    def live():
        auth.check_time(permit,clock())
        require(m.verify(**review)==profile and live_trust(copy.deepcopy(expected),profile) is True
                and directory_check() is True,"monitored_operation_live_trust")
        auth.check_time(permit,clock())
    def snapshot():
        containers,network=observe_inventory()
        return m.verify_inventory(profile,containers,network,allow_partial=True)
    def effect(args):
        live()
        action(args)
    def worker(binding,op):
        return lifecycle.Adapter(binding=binding,operation=op,ids=ids,images=profile.images,
            identity_digest=expected["database_sha256"],snapshot=snapshot,
            action=effect,observe_boundary=observe_boundary)
    b=tuple(expected[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    adapter=worker(b,expected["operation"])
    def context(p,record):
        live()
        require(record is not None,"monitored_operation_missing_record")
        if record["transaction_id"]==b[0]:
            adapter.validate_context(record)
        elif record["operation"] in (install.OP,"activate_upgrade"):
            require((record["operation"]=="activate_upgrade" and callable(activation_check)
                     or record["operation"]==install.OP and activation_check is None
                     and record["transaction_id"]==anchor) and record["phase"]=="committed"
                and adapter.observed_states()==lifecycle.states(lifecycle.ROLES)
                and observe_boundary("verify_gateways") is True,"monitored_operation_install_boundary")
        else:
            old=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
            worker(old,record["operation"]).validate_context(record)
    def locked_context(journal,p,record):
        verify_history(journal,record,profile,expected,ids,anchor,activation_check=activation_check)
    def apply(step,binding):
        live()
        adapter.apply(step,binding)
    def observe(step,binding):
        live()
        return adapter.observe(step,binding)
    return auth.execute(state_dir,raw,sig,key,operator_pin,expected,
        check_context=context,locked_context=locked_context,apply=apply,observe=observe,resume=resume,clock=clock)
