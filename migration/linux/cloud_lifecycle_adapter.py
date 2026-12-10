"""Cloud existing-stack start/stop adapter; no public or production CLI.

Only a separately reviewed authorized caller may use this adapter under the
canonical controller lock. Independent trust pins, lineage, gateway health,
ingress quiescence and external writer fencing must be provided by that caller.
No creation, deletion, migration, pull, arbitrary shell or ingress mutation.
"""
import hashlib
import json
import time

import compose_plan as plan
import runtime_adoption as adoption
import database_identity as database
import deployment_txn as txn
import release_trust as trust
from lifecycle_actions import container_action
from offline_pg_identity import observe_clean_cluster
from compose_plan import require

ROLES=adoption.ROLES
GATEWAYS=ROLES[2:]
STEPS={
    "start":(0,1,1,2,2,4,4),
    "stop":(4,4,2,1,0,0),
}
EFFECTS={
    "start_database":("start",ROLES[:1]),
    "start_origin":("start",ROLES[1:2]),
    "start_gateways":("start",GATEWAYS),
    "stop_gateways":("stop",tuple(reversed(GATEWAYS))),
    "stop_origin":("stop",ROLES[1:2]),
    "stop_database":("stop",ROLES[:1]),
}


def states(count):
    return {role:"running" if i<count else "exited" for i,role in enumerate(ROLES)}


def boundary(operation,count):
    require(operation in STEPS and type(count) is int and 0<=count<=len(STEPS[operation]),
            "cloud_lifecycle_boundary")
    return states(STEPS[operation][count-1] if count else (0 if operation=="start" else 4))


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


class CloudLifecycle:
    def __init__(self,manifest,release,binding,operation,ids,db_digest,system_id,command,*,
                 fence_check,trust_check,lineage_check,gateway_check):
        require(operation in STEPS,"cloud_lifecycle_operation")
        self.manifest=plan.validate(json.dumps(manifest))
        require(isinstance(binding,tuple) and len(binding)==3 and
                txn.match(plan.IDENTITY,binding[0]) and binding[1]==manifest["deployment_id"]
                and txn.match(plan.HEX,binding[2]),"cloud_lifecycle_binding")
        require(set(ids)==set(ROLES) and len(set(ids.values()))==4 and
                all(txn.match(adoption.ID,cid) for cid in ids.values()),"cloud_lifecycle_ids")
        require(txn.match(plan.HEX,db_digest) and isinstance(system_id,str) and
                system_id.isascii() and system_id.isdecimal() and 10<=len(system_id)<=20
                and not system_id.startswith("0") and int(system_id)<2**64,"cloud_lifecycle_db_pin")
        self.release=release
        self.ids=dict(ids)
        self.binding=binding
        self.operation=operation
        self.db_digest=db_digest
        self.system_id=system_id
        self.command=command
        self.fence_check=fence_check
        self.trust_check=trust_check
        self.lineage_check=lineage_check
        self.gateway_check=gateway_check

    def inventory(self):
        result=adoption.collect(self.manifest,self.command,allow_partial=True)
        expected={role:self.release["images"][role.replace("-","_")]["image_id"] for role in ROLES}
        require(result["state"]=="structure_verified" and result["container_ids"]==self.ids
                and result["image_ids"]==expected,"cloud_lifecycle_inventory_changed")
        return result["states"]

    def check_fence(self):
        require(self.fence_check() is True,"cloud_lifecycle_external_fence")

    def db_online(self):
        raw=self.command(["exec",self.ids["postgres"],"psql","-X","-w","-U","chezhi_migrator",
                          "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",database.QUERY])
        if raw is None:
            return False
        require(database.verify(raw,self.db_digest)["system_identifier"]==self.system_id,
                "cloud_lifecycle_database_changed")
        return True

    def db_offline(self):
        def probe(args,**_):
            return self.command(args)
        found=observe_clean_cluster(self.manifest["pg_volume"],
                  self.release["images"]["postgres"]["image_id"],self.inventory,probe,
                  deployment_id=self.binding[1])
        require(found==self.system_id,"cloud_lifecycle_offline_db_changed")
        return True

    def origin_ready(self):
        return self.command(["exec",self.ids["origin"],"/chezhi-server","health-probe"]) is not None

    def origin_verified(self):
        return self.origin_ready() and self.command(
            ["exec",self.ids["origin"],"/chezhi-server","db-check","--runtime"]) is not None

    def receipt(self,step):
        return digest([self.binding,step,self.ids,self.db_digest,self.system_id])

    def verify_release(self):
        trust.verify_local(self.release,self.manifest,self.command)

    def check_context(self,permit,record):
        require(permit["operation"]==self.operation and
                tuple(permit[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding
                and permit["database_sha256"]==self.db_digest,"cloud_lifecycle_permit_binding")
        require(self.trust_check(permit) is True,"cloud_lifecycle_trust_hold")
        self.verify_release()
        self.check_fence()
        require(record is not None and self.lineage_check(record) is True,"cloud_lifecycle_lineage_hold")
        if record["transaction_id"]==self.binding[0]:
            require(record["operation"]==self.operation,"cloud_lifecycle_record_operation")
            for item in record["receipts"]:
                require(item["evidence_sha256"]==self.receipt(item["step"]),"cloud_lifecycle_receipt_changed")
            count=len(record["receipts"])+(record["phase"]=="pending")
        else:
            require(record["phase"]=="committed" and record["transaction_id"]==permit["previous_transaction_id"]
                    and txn.allowed_transition(record["operation"],self.operation),"cloud_lifecycle_predecessor")
            count=0
        expected=boundary(self.operation,count)
        require(self.inventory()==expected,"cloud_lifecycle_boundary_changed")
        require(self.db_online() if expected["postgres"]=="running" else self.db_offline(),
                "cloud_lifecycle_db_unavailable")

    def index(self,step,binding):
        require(binding==self.binding and step in txn.PLANS[self.operation],"cloud_lifecycle_step")
        return txn.PLANS[self.operation].index(step)

    def apply(self,step,binding):
        index=self.index(step,binding)
        expected=boundary(self.operation,index)
        self.check_fence()
        require(self.inventory()==expected,"cloud_lifecycle_precondition")
        if step not in EFFECTS:
            return
        if step=="start_database":
            require(self.db_offline(),"cloud_lifecycle_offline_db_unavailable")
        if step=="start_origin":
            require(self.db_online(),"cloud_lifecycle_db_unavailable")
        if step=="start_gateways":
            require(self.origin_verified(),"cloud_lifecycle_origin_unavailable")
        verb,roles=EFFECTS[step]
        current=dict(expected)
        for role in roles:
            self.check_fence()
            require(self.inventory()==current,"cloud_lifecycle_precondition")
            require(self.command(container_action(verb,role,self.ids[role])) is not None,
                    "cloud_lifecycle_effect_unconfirmed")
            current[role]="running" if verb=="start" else "exited"
            require(self.inventory()==current,"cloud_lifecycle_effect_state")

    def observe(self,step,binding):
        index=self.index(step,binding)
        expected=boundary(self.operation,index+1)
        deadline=time.monotonic()+40
        while time.monotonic()<deadline:
            self.check_fence()
            require(self.inventory()==expected,"cloud_lifecycle_postcondition")
            if step in ("verify_identity","start_database","verify_database","stop_database","verify_stopped"):
                good=self.db_online() if expected["postgres"]=="running" else self.db_offline()
            elif step=="start_origin":
                good=self.origin_ready()
            elif step=="verify_origin":
                good=self.origin_verified()
            elif step in ("start_gateways","verify_gateways"):
                good=self.origin_verified() and self.gateway_check(self.ids.copy()) is True
            else:
                good=True
            if good:
                return self.receipt(step)
            time.sleep(.5)
        return None
