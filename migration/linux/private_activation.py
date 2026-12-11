"""V2 signed upgrade activation and historical lifecycle verification.

Observation-only handoff under the existing journal lock. Review evidence is
not an operation permit. Callers independently verify publisher/custody and
live runtime health/fencing; no production CLI or automatic trust discovery.
"""
import copy

import deployment_txn as txn
import private_lifecycle_adapter as lifecycle
import private_upgrade_driver as driver
import private_upgrade as upgrade_contract
import private_install
import release_trust as trust
from compose_plan import require, exact_keys, HEX, IDENTITY
from host_custody import valid_system_id
from runtime_adoption import ID, IMAGE_ID

SCHEMA="chezhi.private.upgrade-completion.v2"
FIELDS=("schema","host_sha256","deployment_id","activation_id","upgrade_id",
        "upgrade_record_sha256","database_sha256","system_identifier","old_ids","new_ids",
        "old_images","new_images","transition","review_report_sha256")
ROLES=lifecycle.ROLES


def valid_map(values,pattern):
    return (exact_keys(values,ROLES) and all(txn.match(pattern,x) for x in values.values())
            and len(set(values.values()))==len(ROLES))


def verify_proof(raw,sig,key,pin,activation,upgrade,*,ids,images,db_digest,host,release):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192 and isinstance(key,bytes),
            "private_activation_proof_size")
    trust.verify_signature(raw,sig,key,pin)
    data=upgrade_contract.v.parse(raw)
    txn.validate(activation)
    txn.validate(upgrade)
    require(exact_keys(data,FIELDS) and data["schema"]==SCHEMA
            and activation["operation"]=="activate_upgrade" and activation["phase"]=="committed"
            and activation["previous_transaction_id"]==upgrade["transaction_id"]
            and txn.predecessor_matches(upgrade,activation),"private_activation_contract")
    t=upgrade["upgrade_transition"]
    require(data["transition"]==t and t["new_release_sha256"]==release
            and data["host_sha256"]==host and data["database_sha256"]==db_digest
            and valid_system_id(data["system_identifier"]) and data["deployment_id"]==upgrade["deployment_id"]
            and data["activation_id"]==activation["transaction_id"]
            and data["upgrade_id"]==upgrade["transaction_id"]
            and data["upgrade_record_sha256"]==txn.record_digest(upgrade)
            and txn.match(HEX,data["review_report_sha256"]) and data["review_report_sha256"]!="0"*64,
            "private_activation_binding")
    old,new=data["old_ids"],data["new_ids"]
    old_images,new_images=data["old_images"],data["new_images"]
    require(valid_map(old,ID) and valid_map(new,ID) and valid_map(old_images,IMAGE_ID)
            and valid_map(new_images,IMAGE_ID) and new==ids and new_images==images,
            "private_activation_identity")
    changed={r for r in ROLES if old[r]!=new[r]}
    require(changed and changed.issubset({r.replace("_","-") for r in upgrade_contract.APP_ROLES})
            and changed=={r for r in ROLES if old_images[r]!=new_images[r]}
            and all(new[r] not in old.values() for r in changed),
            "private_activation_changed_roles")
    b=(upgrade["transaction_id"],upgrade["deployment_id"],upgrade["manifest_sha256"])
    for i,item in enumerate(upgrade["receipts"]):
        step=item["step"]
        if i==driver.PAIR:
            require(item["evidence_sha256"]!="0"*64,"private_activation_pair")
            continue
        if i==driver.SWITCH:
            digest=txn.record_digest([b,step,t["new_manifest_sha256"],old,new,data["system_identifier"],
                upgrade["receipts"][driver.PAIR]["evidence_sha256"]])
        else:
            digest=txn.record_digest(["chezhi.private.upgrade.v2",b,step,old if i<driver.SWITCH else new,
                db_digest,data["system_identifier"],t])
        require(item["evidence_sha256"]==digest,"private_activation_upgrade_receipt")
    require(activation["receipts"][0]["evidence_sha256"]==txn.record_digest(
            [upgrade,activation["transaction_id"],activation["manifest_sha256"],trust.sha(raw)]),
            "private_activation_receipt")
    return data


def verify_history(journal,record,ids,images,db_digest,host,dep,manifest,release,*,
                   proofs,review_key,review_pin):
    seen=set()
    while record is not None:
        tid=record["transaction_id"]
        require(tid not in seen and len(seen)<4096 and record["deployment_id"]==dep
                and record["manifest_sha256"]==manifest,"private_operation_lineage")
        seen.add(tid)
        prior=record.get("previous_transaction_id")
        if record["operation"]=="activate_upgrade":
            require(tid in proofs and review_key is not None,"private_activation_proof_required")
            old=txn.archive_record(journal.directory,prior)
            require(old is not None,"private_activation_missing_upgrade")
            data=verify_proof(*proofs[tid],review_key,review_pin,record,old,
                ids=ids,images=images,db_digest=db_digest,host=host,release=release)
            require(prior not in seen,"private_activation_history_cycle")
            seen.add(prior)
            manifest=old["manifest_sha256"]
            release=data["transition"]["old_release_sha256"]
            ids,images=data["old_ids"],data["old_images"]
            prior=old["previous_transaction_id"]
            record=txn.archive_record(journal.directory,prior)
            require(txn.predecessor_matches(record,old),"private_activation_old_predecessor")
            continue
        if record["operation"]==private_install.OP:
            private_install.verify_anchor(record,ids,images,db_digest,release)
            break
        require(record["operation"] in lifecycle.POST,"private_operation_lineage")
        b=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        for item in record["receipts"]:
            digest=lifecycle.digest(["chezhi.private.lifecycle.v2",b,record["operation"],
                item["step"],ids,images,db_digest])
            require(item["evidence_sha256"]==digest,"private_operation_receipt")
        if prior is None:
            require(record["operation"]=="stop" and record["phase"]=="committed",
                    "private_operation_anchor")
            break
        previous=txn.archive_record(journal.directory,prior)
        require(txn.predecessor_matches(previous,record),"private_operation_predecessor_lineage")
        record=previous


def activate(state_dir,raw,sig,key,pin,*,upgrade_id,activation_id,dep,manifest,release,
             ids,images,db_digest,host,system_id,publisher_pin,operator_pin,custody_pin,
             live_check,proofs=None):
    require(all(txn.match(HEX,x) and x!="0"*64 for x in (pin,publisher_pin,operator_pin,custody_pin))
            and len({pin,publisher_pin,operator_pin,custody_pin})==4,
            "private_activation_independent_authorities")
    require(callable(live_check) and valid_system_id(system_id),"private_activation_live_required")
    proofs=dict(proofs or {})
    with txn.locked(state_dir) as journal:
        current=journal.read()
        require(current is not None,"private_activation_missing")
        replay=current["transaction_id"]==activation_id
        old=txn.archive_record(journal.directory,upgrade_id) if replay else current
        require(old is not None and old["transaction_id"]==upgrade_id
                and old["operation"]=="upgrade" and old["phase"]=="committed",
                "private_activation_upgrade")
        proposed=dict(schema=txn.SCHEMA,transaction_id=activation_id,deployment_id=dep,
            manifest_sha256=manifest,operation="activate_upgrade",phase="committed",
            previous_transaction_id=upgrade_id,receipts=[dict(step="verify_active_release",
                evidence_sha256=txn.record_digest([old,activation_id,manifest,trust.sha(raw)]))])
        def verify(record):
            require(record==old,"private_activation_record_changed")
            data=verify_proof(raw,sig,key,pin,proposed,record,ids=ids,images=images,
                             db_digest=db_digest,host=host,release=release)
            require(data["system_identifier"]==system_id,"private_activation_system_id")
            previous=txn.archive_record(journal.directory,record["previous_transaction_id"])
            require(txn.predecessor_matches(previous,record),"private_activation_predecessor")
            verify_history(journal,previous,data["old_ids"],data["old_images"],db_digest,host,dep,
                           record["manifest_sha256"],data["transition"]["old_release_sha256"],
                           proofs=proofs,review_key=key,review_pin=pin)
            require(live_check(copy.deepcopy(data)) is True and journal.read()==current,
                    "private_activation_live_hold")
            return trust.sha(raw)
        return journal.activate_upgrade(upgrade_id,activation_id,dep,manifest,verify=verify)
