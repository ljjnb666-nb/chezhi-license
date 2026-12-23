"""Independent signed upgrade completion evidence for historical verification.

A durable review signature attests the complete upgraded journal and reviewed
runtime transition, not merely a claimed success flag. It does not itself
prove live health or authorize any Docker action. The current operation
still requires fresh publisher/operator/custody checks and external fencing.
"""
import json
import re

import deployment_txn as txn
import release_trust as trust
import runtime_adoption as adoption
import host_custody as custody
from compose_plan import Hold,require,exact_keys,unique_object,HEX,IDENTITY

SCHEMA="chezhi.compose.upgrade-completion.v1"
FIELDS=("schema","host_sha256","deployment_id","activation_id","upgrade_id",
        "upgrade_record_sha256","database_sha256","system_identifier",
        "old_ids","new_ids","transition","review_report_sha256")


def valid_ids(ids):
    return (exact_keys(ids,adoption.ROLES) and all(txn.match(adoption.ID,v) for v in ids.values())
            and len(set(ids.values()))==len(adoption.ROLES))


def verify(raw,signature,key,key_pin,*,activation,upgrade,ids,db_digest,system_id,
           host_sha256,release_pin):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192 and isinstance(signature,bytes)
            and isinstance(key,bytes),"upgrade_lineage_proof_size")
    trust.verify_signature(raw,signature,key,key_pin)
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("upgrade_lineage_json") from None
    require(exact_keys(data,FIELDS) and data["schema"]==SCHEMA,"upgrade_lineage_contract")
    txn.validate(activation)
    txn.validate(upgrade)
    require(activation["operation"]=="activate_upgrade" and activation["phase"]=="committed"
            and activation["previous_transaction_id"]==upgrade["transaction_id"]
            and txn.predecessor_matches(upgrade,activation),"upgrade_lineage_activation")
    transition=upgrade["upgrade_transition"]
    require(data["transition"]==transition and release_pin==
            (transition["new_sequence"],transition["new_release_sha256"]),
            "upgrade_lineage_release")
    require(txn.match(HEX,host_sha256) and txn.match(HEX,db_digest) and custody.valid_system_id(system_id)
            and data["host_sha256"]==host_sha256 and data["database_sha256"]==db_digest
            and data["system_identifier"]==system_id and data["deployment_id"]==upgrade["deployment_id"]
            and data["activation_id"]==activation["transaction_id"]
            and data["upgrade_id"]==upgrade["transaction_id"]
            and data["upgrade_record_sha256"]==txn.record_digest(upgrade)
            and txn.match(HEX,data["review_report_sha256"]) and data["review_report_sha256"]!="0"*64,
            "upgrade_lineage_binding")
    old,new=data["old_ids"],data["new_ids"]
    require(valid_ids(old) and valid_ids(new) and new==ids and old["postgres"]==new["postgres"]
            and any(old[r]!=new[r] for r in adoption.ROLES[1:]),"upgrade_lineage_runtime")
    require(all(old[r]==new[r] or new[r] not in old.values() for r in adoption.ROLES),
            "upgrade_lineage_reassigned_id")
    # Require the production switch observer's exact receipt format; a test
    # fixture's synthetic receipt cannot enter this production history path.
    steps=txn.PLANS["upgrade"]
    binding=(upgrade["transaction_id"],upgrade["deployment_id"],upgrade["manifest_sha256"])
    pair=upgrade["receipts"][steps.index("verify_paired_backup")]["evidence_sha256"]
    switch=upgrade["receipts"][steps.index("switch_runtime")]["evidence_sha256"]
    require(switch==txn.record_digest([binding,"switch_runtime",activation["manifest_sha256"],
              old,new,system_id,pair]),"upgrade_lineage_switch_receipt")
    require(activation["receipts"][0]["evidence_sha256"]==
            txn.record_digest([upgrade,activation["transaction_id"],activation["manifest_sha256"],trust.sha(raw)]),
            "upgrade_lineage_activation_receipt")
    return data
