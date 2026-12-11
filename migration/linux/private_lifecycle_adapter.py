"""Five-role lifecycle adapter for the reviewed L2 durable journal.

No Docker command runner, no CLI, no implicit authorization or repair.
The caller must bind independent release, host, database and operator trust.
Only reviewed exact-ID actions and independently verified observations are accepted.
"""
import hashlib
import json

from compose_plan import require, HEX
from deployment_txn import PLANS, match
from private_runtime_adoption import ROLES
from runtime_adoption import ID, IMAGE_ID

GATEWAYS = ROLES[2:]
ACTIONS = {
    "start_database": ("start", ROLES[:1]),
    "start_origin": ("start", ROLES[1:2]),
    "start_gateways": ("start", GATEWAYS),
    "stop_gateways": ("stop", tuple(reversed(GATEWAYS))),
    "stop_origin": ("stop", ROLES[1:2]),
    "stop_database": ("stop", ROLES[:1]),
}
POST = {
    "start": {"verify_identity": (), "start_database": ROLES[:1], "verify_database": ROLES[:1],
              "start_origin": ROLES[:2], "verify_origin": ROLES[:2],
              "start_gateways": ROLES, "verify_gateways": ROLES},
    "stop": {"verify_identity": ROLES, "quiesce_ingress": ROLES, "stop_gateways": ROLES[:2],
             "stop_origin": ROLES[:1], "stop_database": (), "verify_stopped": ()}
}


def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def states(running):
    return {role:"running" if role in running else "exited" for role in ROLES}


def expected(operation, count):
    require(operation in POST and type(count) is int and 0<=count<=len(PLANS[operation]),
            "private_lifecycle_step")
    return states(POST[operation][PLANS[operation][count-1]] if count else
                  (ROLES if operation=="stop" else ()))


def effect(verb, role, cid):
    require(verb in ("start","stop") and role in ROLES and match(ID,cid),
            "private_lifecycle_effect")
    return ["start",cid] if verb=="start" else ["stop","--time",
        "30" if role=="postgres" else "10" if role=="private-unix" else "25",cid]


class Adapter:
    def __init__(self, *, binding, operation, ids, images, identity_digest, snapshot, action, observe_boundary):
        require(operation in POST and len(binding)==3 and match(HEX,binding[2])
                and match(HEX,identity_digest) and identity_digest!="0"*64,
                "private_lifecycle_binding")
        require(set(ids)==set(images)==set(ROLES) and len(set(ids.values()))==len(ROLES)
                and len(set(images.values()))==len(ROLES)
                and all(match(ID,x) for x in ids.values())
                and all(match(IMAGE_ID,x) for x in images.values()),"private_lifecycle_ids")
        require(all(callable(x) for x in (snapshot,action,observe_boundary)),"private_lifecycle_callbacks")
        self.binding=tuple(binding)
        self.operation=operation
        self.ids=dict(ids)
        self.images=dict(images)
        self.identity=identity_digest
        self.snapshot=snapshot
        self.action=action
        self.observe_boundary=observe_boundary

    def observed_states(self):
        report=self.snapshot()
        require(report["container_ids"]==self.ids and report["image_ids"]==self.images
                and set(report["states"])==set(ROLES),"private_lifecycle_inventory_changed")
        return report["states"]

    def receipt(self,step):
        return digest(["chezhi.private.lifecycle.v2",self.binding,self.operation,step,
                       self.ids,self.images,self.identity])

    def validate_context(self,record):
        require(tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding
                and record["operation"]==self.operation,"private_lifecycle_record_binding")
        for receipt in record["receipts"]:
            require(receipt["evidence_sha256"]==self.receipt(receipt["step"]),
                    "private_lifecycle_receipt_changed")
        count=len(record["receipts"])+(record["phase"]=="pending")
        require(self.observed_states()==expected(self.operation,count),
                "private_lifecycle_postcondition_unknown")
        if count:
            require(self.observe_boundary(PLANS[self.operation][count-1]) is True,
                    "private_lifecycle_boundary_unconfirmed")

    def apply(self,step,binding):
        require(tuple(binding)==self.binding and step in PLANS[self.operation],"private_lifecycle_step_binding")
        index=PLANS[self.operation].index(step)
        prior=expected(self.operation,index)
        require(self.observed_states()==prior,"private_lifecycle_precondition")
        if index:
            require(self.observe_boundary(PLANS[self.operation][index-1]) is True,
                    "private_lifecycle_predecessor_unconfirmed")
        if step not in ACTIONS:
            return
        verb,roles=ACTIONS[step]
        for role in roles:
            require(self.observed_states()==prior,"private_lifecycle_effect_precondition")
            self.action(effect(verb,role,self.ids[role]))
            prior=dict(prior,**{role:"running" if verb=="start" else "exited"})
            require(self.observed_states()==prior,"private_lifecycle_effect_postcondition")

    def observe(self,step,binding):
        require(tuple(binding)==self.binding and step in PLANS[self.operation],"private_lifecycle_step_binding")
        index=PLANS[self.operation].index(step)+1
        if self.observed_states()!=expected(self.operation,index):
            return None
        return self.receipt(step) if self.observe_boundary(step) is True else None
