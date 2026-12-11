"""Signed V2 start/stop bridge over the existing L2 authorization kernel.

Not a production CLI. Independently verified publisher, operator, custody,
host, external fence and database evidence are mandatory caller obligations.
The trust callback is rechecked before each exact-ID effect; it must not
derive its expected context from the supplied approval.
"""
import time

import operation_authorization as auth
import deployment_txn as txn
import private_lifecycle_adapter as lifecycle
from compose_plan import require, exact_keys, HEX
import release_trust as trust


def execute(state_dir, raw, signature, operator_key, operator_pin, expected, *,
            publisher_pin, custody_pin, ids, images, snapshot, action,
            observe_boundary, verify_trust, resume=False, clock=lambda:int(time.time())):
    require(exact_keys(expected,auth.CONTEXT) and expected["operation"] in lifecycle.POST,
            "private_operation_context")
    require(all(trust.match(HEX,p) and p!="0"*64 for p in
                (operator_pin,publisher_pin,custody_pin))
            and len({operator_pin,publisher_pin,custody_pin})==3,
            "private_operation_separate_authorities")
    require(callable(verify_trust),"private_operation_trust_required")
    permit=auth.verify(raw,signature,operator_key,operator_pin,expected,clock())
    binding=tuple(expected[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    def live():
        auth.check_time(permit,clock())
        require(verify_trust(dict(expected)) is True,"private_operation_live_trust")
        auth.check_time(permit,clock())
    def guarded_action(args):
        live()
        action(args)
    def worker(b,op):
        return lifecycle.Adapter(binding=b,operation=op,ids=ids,images=images,
            identity_digest=expected["database_sha256"],snapshot=snapshot,
            action=guarded_action,observe_boundary=observe_boundary)
    adapter=worker(binding,expected["operation"])
    def context(p,record):
        live()
        require(record is not None,"private_operation_missing_predecessor")
        if record["transaction_id"]==binding[0]:
            adapter.validate_context(record)
        else:
            require(record["phase"]=="committed" and record["transaction_id"]==expected["previous_transaction_id"]
                    and record["operation"] in lifecycle.POST,"private_operation_predecessor")
            old=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
            worker(old,record["operation"]).validate_context(record)
    def locked_context(journal,p,record):
        # Verify the full exact V2 receipt lineage, not merely the most recent
        # transaction. Old V1 receipts cannot be silently reinterpreted.
        seen=set()
        while record is not None:
            tid=record["transaction_id"]
            require(tid not in seen and len(seen)<4096 and record["operation"] in lifecycle.POST
                    and record["deployment_id"]==binding[1] and record["manifest_sha256"]==binding[2],
                    "private_operation_lineage")
            seen.add(tid)
            b=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
            old=worker(b,record["operation"])
            for receipt in record["receipts"]:
                require(receipt["evidence_sha256"]==old.receipt(receipt["step"]),
                        "private_operation_receipt")
            prior=record.get("previous_transaction_id")
            if prior is None:
                require(record["operation"]=="stop" and record["phase"]=="committed",
                        "private_operation_anchor")
                break
            predecessor=txn.archive_record(journal.directory,prior)
            require(txn.predecessor_matches(predecessor,record),"private_operation_predecessor_lineage")
            record=predecessor
    def apply(step,b):
        live()
        adapter.apply(step,b)
    def observe(step,b):
        live()
        return adapter.observe(step,b)
    return auth.execute(state_dir,raw,signature,operator_key,operator_pin,expected,
                        check_context=context,locked_context=locked_context,
                        apply=apply,observe=observe,resume=resume,clock=clock)
