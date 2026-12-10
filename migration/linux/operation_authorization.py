"""Signed, short-lived operation authorization and locked execution bridge.

This is not a production CLI. A reviewed adapter must derive the expected
context independently, verify the live host/release/DB and fence all writers.
Never use the approval itself as the source of expected identity or trust pins.
"""
import json
import time

from compose_plan import Hold, require, exact_keys, unique_object, HEX, IDENTITY
import release_trust as trust
import deployment_txn as txn
from controller_executor import SUPPORTED, drive

SCHEMA="chezhi.compose.operation-authorization.v1"
MAX_LIFETIME=900
CONTEXT=("host_sha256","release_sha256","database_sha256","manifest_sha256",
         "deployment_id","transaction_id","previous_transaction_id","operation")
FIELDS=("schema",*CONTEXT,"issued_at","expires_at")


def check_time(permit,now):
    require(type(now) is int and permit["issued_at"]<=now<permit["expires_at"],
            "operation_authorization_expired_or_future")


def verify(raw,signature,key,key_pin,expected,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"operation_authorization_size")
    trust.verify_signature(raw,signature,key,key_pin)
    try:
        permit=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("operation_authorization_json") from None
    require(exact_keys(permit,FIELDS) and permit["schema"]==SCHEMA,
            "operation_authorization_contract")
    require(exact_keys(expected,CONTEXT) and all(permit[k]==expected[k] for k in CONTEXT),
            "operation_authorization_context")
    for field in ("host_sha256","release_sha256","database_sha256","manifest_sha256"):
        require(txn.match(HEX,permit[field]),"operation_authorization_digest")
    for field in ("deployment_id","transaction_id"):
        require(txn.match(IDENTITY,permit[field]),"operation_authorization_identity")
    op=permit["operation"]
    require(op in SUPPORTED,"operation_authorization_unsupported")
    previous=permit["previous_transaction_id"]
    require((op=="install_preprovisioned" and previous is None) or
            (op in ("start","stop") and txn.match(IDENTITY,previous) and previous!=permit["transaction_id"]),
            "operation_authorization_predecessor")
    issued,expires=permit["issued_at"],permit["expires_at"]
    require(type(issued) is int and type(expires) is int and
            0<issued<expires<2**63 and expires-issued<=MAX_LIFETIME,"operation_authorization_lifetime")
    check_time(permit,now)
    return permit


def execute(state_dir,raw,signature,key,key_pin,expected,*,check_context,
            apply,observe,resume=False,clock=lambda:int(time.time()),locked_context=None):
    """Verify approval before journal rotation and all effects.

    check_context receives (permit, record) under the canonical lock; for fresh
    install record may be None, for rotation it is the committed predecessor.
    It must check independently trusted context, actual postconditions for
    recovery, and reject unsafe state by raising. No generic shell adapter.
    Expiration prevents further actions; an independently reauthorized resume
    of the same bound transaction can reconcile prior effects without replay.
    """
    require(type(resume) is bool,"operation_authorization_resume_flag")
    permit=verify(raw,signature,key,key_pin,expected,clock())
    op=permit["operation"]
    binding=tuple(permit[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    previous=permit["previous_transaction_id"]
    with txn.locked(state_dir) as journal:
        check_time(permit,clock())
        def validate(record):
            if locked_context is not None:
                locked_context(journal,permit.copy(),record)
            check_context(permit.copy(),record)
        record=journal.read()
        if record is not None and record["transaction_id"]==binding[0]:
            journal.bound(*binding)
            require(record["operation"]==op and record.get("previous_transaction_id")==previous,
                    "operation_authorization_record_mismatch")
            require(resume or record["phase"]=="committed","operation_authorization_resume_required")
            validate(record)
        else:
            require(not resume,"operation_authorization_resume_missing")
            if op=="install_preprovisioned":
                require(record is None,"operation_authorization_existing_controller")
            else:
                require(record is not None and record["transaction_id"]==previous
                        and record["phase"]=="committed" and
                        (record["deployment_id"],record["manifest_sha256"])==binding[1:]
                        and txn.allowed_transition(record["operation"],op),"operation_authorization_transition")
            validate(record)
            check_time(permit,clock())
            if op=="install_preprovisioned":
                journal.begin(*binding,op)
            else:
                journal.begin_next(previous,*binding,op)
        def guarded_apply(step,context):
            check_time(permit,clock())
            apply(step,context)
        # Do not record pending intent if the approval has already expired.
        # The guarded effect checks again after the kernel's durable intent write.
        def validate_context(current):
            validate(current)
        check_time(permit,clock())
        return drive(journal,binding,op,apply=guarded_apply,observe=observe,
                     validate_context=validate_context,resume=resume)
