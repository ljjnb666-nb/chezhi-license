"""Hosted-only signed activation and real post-upgrade lifecycle."""
import json
import secrets
import time

import deployment_txn as txn
import private_activation as activation
import private_operation
import operation_authorization as auth
import private_upgrade_driver as driver
import private_lifecycle_adapter as lifecycle
import host_custody
import release_trust as trust
from compose_plan import require, Hold


def verify_activation(root,directory,committed,expected,ids,images,old_images,
                      snapshot,healthy,run,host,pins,operator_key,openssl,work,db_pin,system_id):
    aid=secrets.token_hex(16)
    transition=committed["upgrade_transition"]
    manifest=transition["new_manifest_sha256"]
    release=transition["new_release_sha256"]
    dep=committed["deployment_id"]
    openssl("genpkey","-algorithm","ED25519","-out",work/"review.key")
    review=openssl("pkey","-in",work/"review.key","-pubout","-outform","DER")
    review_pin=trust.sha(review)
    def sign(data,name):
        raw=json.dumps(data,sort_keys=True,separators=(",",":")).encode()
        path=work/"activation-sign-input"
        path.write_bytes(raw)
        return raw,openssl("pkeyutl","-sign","-inkey",work/(name+".key"),"-rawin","-in",path)
    data=dict(schema=activation.SCHEMA,host_sha256=host["host_sha256"],deployment_id=dep,
        activation_id=aid,upgrade_id=committed["transaction_id"],upgrade_record_sha256=txn.record_digest(committed),
        database_sha256=db_pin,system_identifier=system_id,old_ids=expected["old_ids"],new_ids=ids,
        old_images=old_images,new_images=images,transition=transition,
        review_report_sha256=lifecycle.digest(["synthetic-independent-review",committed,ids]))
    raw,sig=sign(data,"review")
    def live_review(proof):
        return (proof==data and host_custody.observe_host(run)==host
                and snapshot(True)["container_ids"]==ids and snapshot(True)["image_ids"]==images
                and snapshot(True)["states"]==lifecycle.states(driver.ROLES)
                and healthy(len(driver.STEPS),ids))
    def activate(r,s,check=live_review):
        return activation.activate(str(directory),r,s,review,review_pin,
            upgrade_id=committed["transaction_id"],activation_id=aid,dep=dep,manifest=manifest,
            release=release,ids=ids,images=images,db_digest=db_pin,host=host["host_sha256"],system_id=system_id,
            publisher_pin=pins["publisher"],operator_pin=pins["operator"],custody_pin=pins["custody"],
            live_check=check)
    for bad_raw,bad_sig,reason,check in (
        (raw,bytes([sig[0]^1])+sig[1:],"release_signature_invalid",live_review),
        (*sign(dict(data,upgrade_record_sha256="f"*64),"review"),"private_activation_binding",live_review),
        (raw,sig,"private_activation_live_hold",lambda _:False),
    ):
        try:
            activate(bad_raw,bad_sig,check)
        except Hold as exc:
            require(str(exc)==reason,"private_v2_activation_unexpected_hold_"+str(exc))
        else:
            require(False,"private_v2_activation_negative_accepted")
        with txn.locked(str(directory)) as j:
            require(j.read()==committed,"private_v2_activation_negative_changed")
    active=activate(raw,sig)
    require(activate(raw,sig)==active,"private_v2_activation_replay")
    with txn.locked(str(directory)) as j:
        require(txn.archive_record(j.directory,committed["transaction_id"])==committed
                and txn.release_floor(j.directory,j.read())==(transition["new_sequence"],release),
                "private_v2_activation_floor")
    print("L4_V2_REAL_SIGNED_ACTIVATION_HISTORY_AND_RELEASE_FLOOR PASS",flush=True)
    previous=aid
    for operation in ("stop","start"):
        ctx=dict(host_sha256=host["host_sha256"],release_sha256=release,database_sha256=db_pin,
                 manifest_sha256=manifest,deployment_id=dep,transaction_id=secrets.token_hex(16),
                 previous_transaction_id=previous,operation=operation)
        now=int(time.time())
        permit,signature=sign(dict(schema=auth.SCHEMA,**ctx,issued_at=now-1,expires_at=now+299),"operator")
        effects=[]
        def action(args):
            effects.append(tuple(args))
            run(args,timeout=55)
        def live(c):
            report=snapshot(True)
            return c==ctx and host_custody.observe_host(run)==host and report["container_ids"]==ids and report["image_ids"]==images
        def execute(p,s,proofs):
            return private_operation.execute(str(directory),p,s,operator_key,pins["operator"],ctx,
                publisher_pin=pins["publisher"],custody_pin=pins["custody"],ids=ids,images=images,
                snapshot=lambda:snapshot(True),action=action,observe_boundary=lambda _:healthy(len(driver.STEPS),ids),
                verify_trust=live,activation_proofs=proofs,review_key=review,review_pin=review_pin)
        old_permit,old_sig=sign(dict(schema=auth.SCHEMA,**dict(ctx,manifest_sha256=committed["manifest_sha256"],
                     release_sha256=transition["old_release_sha256"]),issued_at=now-1,expires_at=now+299),"operator")
        for p,s,proofs,reason in ((old_permit,old_sig,{aid:(raw,sig)},"operation_authorization_context"),
                                 (permit,signature,{},"private_activation_proof_required")):
            before=txn.status(str(directory))
            try:
                execute(p,s,proofs)
            except Hold as exc:
                require(str(exc)==reason,"private_v2_post_activation_unexpected_hold_"+str(exc))
            else:
                require(False,"private_v2_post_activation_negative_accepted")
            require(not effects and txn.status(str(directory))==before,"private_v2_post_activation_negative_effect")
        result=execute(permit,signature,{aid:(raw,sig)})
        require(result["phase"]=="committed" and len(effects)==5 and len(set(effects))==5,
                "private_v2_post_activation_effects")
        require(execute(permit,signature,{aid:(raw,sig)})==result and len(effects)==5,
                "private_v2_post_activation_replay")
        previous=ctx["transaction_id"]
    print("L4_V2_REAL_POST_ACTIVATION_SIGNED_STOP_START_AND_OLD_PERMIT_DENIAL PASS",flush=True)
