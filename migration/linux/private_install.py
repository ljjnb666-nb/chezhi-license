"""V2 signed preprovisioned install, with no DB creation or production CLI."""
import copy
import json
import time
import deployment_txn as txn
import operation_authorization as auth
import private_deployment_contract as contract
import private_runtime_adoption as adoption
import private_lifecycle_adapter as lifecycle
from compose_plan import require, exact_keys, HEX, IDENTITY

OP="install_preprovisioned"
ROLES=adoption.ROLES
STEPS=txn.PLANS[OP]
STAGES=((),ROLES[:1],ROLES[:1],ROLES[:2],ROLES[:2],ROLES,ROLES)
CREATE={"create_database":ROLES[:1],"create_origin":ROLES[1:2],"create_gateways":ROLES[2:]}

def boundary(count):
    require(type(count) is int and 0<=count<=len(STEPS),"private_install_boundary")
    return STAGES[count-1] if count else ()

def create_args(step):
    require(step in CREATE,"private_install_create_step")
    return ["up","-d","--no-deps","--no-build","--pull","never","--no-recreate",
            "--wait","--wait-timeout","90",*CREATE[step]]

def receipt(binding,step,ids,images,db_digest,release):
    return lifecycle.digest(["chezhi.private.install.v2",binding,step,ids,images,db_digest,release])

def verify_anchor(record,ids,images,db_digest,release):
    txn.validate(record)
    require(record["operation"]==OP and record["phase"]=="committed"
            and "previous_transaction_id" not in record and set(ids)==set(images)==set(ROLES),
            "private_install_anchor")
    b=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    for i,item in enumerate(record["receipts"]):
        require(item["evidence_sha256"]==receipt(b,item["step"],
                {r:ids[r] for r in boundary(i+1)},images,db_digest,release),"private_install_anchor_receipt")
    return True

class Adapter:
    def __init__(self,expected,manifest,images,*,snapshot,create,verify_trust,preprovisioned,healthy):
        self.expected=copy.deepcopy(expected)
        self.manifest=contract.validate_manifest(json.dumps(manifest))
        require(exact_keys(expected,auth.CONTEXT) and expected["operation"]==OP
                and expected["previous_transaction_id"] is None
                and expected["deployment_id"]==self.manifest["deployment_id"]
                and txn.match(IDENTITY,expected["transaction_id"])
                and all(txn.match(HEX,expected[k]) and expected[k]!="0"*64 for k in
                    ("manifest_sha256","release_sha256","database_sha256","host_sha256")),"private_install_context")
        require(set(images)==set(ROLES) and len(set(images.values()))==len(ROLES)
                and all(txn.match(adoption.a.IMAGE_ID,x) for x in images.values()),"private_install_images")
        require(all(callable(x) for x in (snapshot,create,verify_trust,preprovisioned,healthy)),"private_install_callbacks")
        self.binding=tuple(expected[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        self.images=dict(images)
        self.snapshot=snapshot
        self.create=create
        self.verify_trust=verify_trust
        self.preprovisioned=preprovisioned
        self.healthy=healthy
        self.pinned={}

    def stage(self,count):
        roles=boundary(count)
        report=self.snapshot(roles)
        ids=report["container_ids"]
        require(set(ids)==set(roles) and len(set(ids.values()))==len(roles)
                and all(txn.match(adoption.a.ID,x) for x in ids.values())
                and report["image_ids"]=={r:self.images[r] for r in roles}
                and report["states"]==dict.fromkeys(roles,"running")
                and all(ids.get(r)==cid for r,cid in self.pinned.items()),"private_install_inventory")
        return ids

    def check(self,ids):
        require(self.preprovisioned() is True if not ids else self.healthy(dict(ids)) is True,
                "private_install_health_or_preprovisioned")

    def proof(self,step,ids):
        return receipt(self.binding,step,ids,self.images,self.expected["database_sha256"],self.expected["release_sha256"])

    def validate(self,record):
        count=0
        if record is not None:
            require(record["operation"]==OP and tuple(record[k] for k in
                ("transaction_id","deployment_id","manifest_sha256"))==self.binding,"private_install_record")
            count=len(record["receipts"])+(record["phase"]=="pending")
        ids=self.stage(count)
        if record is not None:
            for i,item in enumerate(record["receipts"]):
                require(item["evidence_sha256"]==self.proof(item["step"],
                    {r:ids[r] for r in boundary(i+1)}),"private_install_receipt")
        self.check(ids)
        self.pinned.update(ids)

    def apply(self,step,binding):
        require(binding==self.binding and step in STEPS,"private_install_step")
        i=STEPS.index(step)
        ids=self.stage(i)
        self.check(ids)
        if step in CREATE:
            require(self.stage(i)==ids,"private_install_changed")
            self.create(create_args(step))

    def observe(self,step,binding):
        require(binding==self.binding and step in STEPS,"private_install_step")
        ids=self.stage(STEPS.index(step)+1)
        self.check(ids)
        self.pinned.update(ids)
        return self.proof(step,ids)

def execute(state_dir,raw,sig,key,pin,expected,adapter,*,publisher_pin,custody_pin,
            resume=False,clock=lambda:int(time.time())):
    require(expected==adapter.expected and all(txn.match(HEX,x) and x!="0"*64 for x in
            (pin,publisher_pin,custody_pin)) and len({pin,publisher_pin,custody_pin})==3,"private_install_authorities")
    permit=auth.verify(raw,sig,key,pin,expected,clock())
    def live():
        auth.check_time(permit,clock())
        require(adapter.verify_trust(copy.deepcopy(expected)) is True,"private_install_live_trust")
        auth.check_time(permit,clock())
    def context(p,record):
        live()
        adapter.validate(record)
    def apply(step,binding):
        live()
        adapter.apply(step,binding)
    def observe(step,binding):
        live()
        return adapter.observe(step,binding)
    return auth.execute(state_dir,raw,sig,key,pin,expected,check_context=context,
                        apply=apply,observe=observe,resume=resume,clock=clock)
