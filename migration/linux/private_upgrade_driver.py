"""Signed V2 durable same-schema upgrade bridge.

No production CLI or automatic rollback. Callers must supply independently
verified release/compatibility, host/custody/fence and fresh restore evidence.
Only the fixed journal plan, exact-ID lifecycle actions and offline switch
arguments can be emitted. The callbacks remain a reviewed trust boundary.
"""
import copy
import time

import deployment_txn as txn
import private_upgrade as upgrade
import private_lifecycle_adapter as lifecycle
import release_trust as trust
import private_runtime_adoption as adoption
import cloud_upgrade_adapter as legacy
from compose_plan import require, exact_keys, HEX, IDENTITY
from host_custody import valid_system_id

SCHEMA="chezhi.private.upgrade-authorization.v2"
CONTEXT=legacy.CONTEXT
STEPS=txn.PLANS["upgrade"]
PAIR=STEPS.index("verify_paired_backup")
SWITCH=STEPS.index("switch_runtime")
ROLES=adoption.ROLES
ACTIONS=lifecycle.ACTIONS


def verify(raw,signature,key,pin,expected,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192,"private_upgrade_permit_size")
    trust.verify_signature(raw,signature,key,pin)
    p=upgrade.v.parse(raw)
    require(exact_keys(p,("schema",*CONTEXT,"issued_at","expires_at"))
            and p["schema"]==SCHEMA and exact_keys(expected,CONTEXT)
            and all(p[k]==expected[k] for k in CONTEXT),"private_upgrade_permit_binding")
    require(all(txn.match(HEX,p[k]) and p[k]!="0"*64 for k in
                ("host_sha256","database_sha256","old_manifest_sha256"))
            and all(txn.match(IDENTITY,p[k]) for k in
                ("deployment_id","transaction_id","previous_transaction_id"))
            and p["transaction_id"]!=p["previous_transaction_id"]
            and valid_system_id(p["system_identifier"]),"private_upgrade_permit_identity")
    require(exact_keys(p["old_ids"],ROLES) and len(set(p["old_ids"].values()))==len(ROLES)
            and all(txn.match(adoption.a.ID,x) for x in p["old_ids"].values()),
            "private_upgrade_permit_ids")
    txn.validate_upgrade_transition(p["transition"],p["old_manifest_sha256"])
    issued,expires=p["issued_at"],p["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,"private_upgrade_permit_expiry")
    return p


def states_at(count,changed):
    require(type(count) is int and 0<=count<=len(STEPS),"private_upgrade_boundary")
    states=dict.fromkeys(ROLES,"running")
    for step in STEPS[:count]:
        if step=="switch_runtime":
            states.update(dict.fromkeys(changed,"created"))
        if step in ACTIONS:
            verb,roles=ACTIONS[step]
            states.update(dict.fromkeys(roles,"running" if verb=="start" else "exited"))
    return states


class Adapter:
    def __init__(self,expected,old,new,old_release,new_release,*,snapshot,action,switch,
                 verify_trust,prior_check,healthy,no_writers,pair_capture,pair_observe):
        self.expected=copy.deepcopy(expected)
        self.binding=tuple(expected[k] for k in ("transaction_id","deployment_id","old_manifest_sha256"))
        self.transition=copy.deepcopy(expected["transition"])
        self.old_ids=dict(expected["old_ids"])
        self.changed=upgrade.transition(old,new,old_release,new_release)
        require(old["deployment_id"]==self.binding[1]
                and old_release["sequence"]==self.transition["old_sequence"]
                and new_release["sequence"]==self.transition["new_sequence"],"private_upgrade_release_binding")
        self.images=[{r:release["images"][r.replace("-","_")]["image_id"] for r in ROLES}
                     for release in (old_release,new_release)]
        require(all(callable(x) for x in (snapshot,action,switch,verify_trust,prior_check,healthy,
                    no_writers,pair_capture,pair_observe)),"private_upgrade_callbacks")
        self.snapshot=snapshot
        self.action=action
        self.switch=switch
        self.verify_trust=verify_trust
        self.prior_check=prior_check
        self.healthy=healthy
        self.no_writers=no_writers
        self.pair_capture=pair_capture
        self.pair_observe=pair_observe
        self.new_ids=None

    def live(self,authorized):
        require(authorized() and self.verify_trust(copy.deepcopy(self.expected)) is True and authorized(),
                "private_upgrade_live_trust")

    def inventory(self,count,override=None):
        after=count>SWITCH
        report=self.snapshot(after)
        ids=report["container_ids"]
        states=states_at(count,self.changed) if override is None else override
        require(report["states"]==states and report["image_ids"]==self.images[after]
                and exact_keys(ids,ROLES) and len(set(ids.values()))==len(ROLES)
                and all(txn.match(adoption.a.ID,x) for x in ids.values()),"private_upgrade_inventory")
        if after:
            require(all(ids[r]==self.old_ids[r] if r not in self.changed else
                        ids[r] not in self.old_ids.values() for r in ROLES),"private_upgrade_candidate_ids")
            if count==SWITCH+1 and override is None:
                upgrade.verify_replacement(self.old_ids,report,self.changed,self.images[1])
            require(self.new_ids is None or ids==self.new_ids,"private_upgrade_candidate_replaced")
            self.new_ids=dict(ids)
        else:
            require(ids==self.old_ids,"private_upgrade_old_ids")
        return ids

    def pair(self):
        receipt=self.pair_observe(self.binding)
        require(txn.match(HEX,receipt) and receipt!="0"*64,"private_upgrade_pair_unconfirmed")
        return receipt

    def receipt(self,step,ids,record):
        if step=="verify_paired_backup":
            return self.pair()
        if step=="switch_runtime":
            return txn.record_digest([self.binding,step,self.transition["new_manifest_sha256"],
                self.old_ids,ids,self.expected["system_identifier"],record["receipts"][PAIR]["evidence_sha256"]])
        return txn.record_digest(["chezhi.private.upgrade.v2",self.binding,step,ids,
            self.expected["database_sha256"],self.expected["system_identifier"],self.transition])

    def boundary(self,count,ids):
        require(self.healthy(count,dict(ids)) is True,"private_upgrade_health")
        if count and STEPS[count-1] in ("verify_writers_quiesced","verify_paired_backup"):
            require(self.no_writers() is True,"private_upgrade_writers")

    def validate(self,journal,record,authorized):
        self.live(authorized)
        require(record["operation"]=="upgrade" and tuple(record[k] for k in
                ("transaction_id","deployment_id","manifest_sha256"))==self.binding
                and record.get("upgrade_transition")==self.transition
                and record.get("previous_transaction_id")==self.expected["previous_transaction_id"],
                "private_upgrade_record")
        prior=txn.archive_record(journal.directory,record["previous_transaction_id"])
        require(txn.predecessor_matches(prior,record) and self.prior_check(journal,prior) is True,
                "private_upgrade_prior")
        count=len(record["receipts"])+(record["phase"]=="pending")
        ids=self.inventory(count)
        for i,r in enumerate(record["receipts"]):
            if i==PAIR:
                if len(record["receipts"])<=SWITCH:
                    require(r["evidence_sha256"]==self.pair(),"private_upgrade_pair_changed")
            else:
                require(r["evidence_sha256"]==self.receipt(r["step"],self.old_ids if i<SWITCH else ids,record),
                        "private_upgrade_receipt_changed")
        self.boundary(count,ids)

    def apply(self,journal,step,binding,authorized):
        require(binding==self.binding,"private_upgrade_binding")
        self.live(authorized)
        i=STEPS.index(step)
        ids=self.inventory(i)
        self.boundary(i,ids)
        if step=="verify_paired_backup":
            require(self.no_writers() is True,"private_upgrade_writers")
            self.pair_capture(binding)
        elif step=="switch_runtime":
            require(journal.read()["receipts"][PAIR]["evidence_sha256"]==self.pair(),
                    "private_upgrade_pair_changed")
            self.live(authorized)
            self.switch(upgrade.switch_args(self.changed))
        elif step in ACTIONS:
            if step=="stop_database":
                require(self.no_writers() is True and
                        journal.read()["receipts"][PAIR]["evidence_sha256"]==self.pair(),
                        "private_upgrade_pair_or_writers")
            verb,roles=ACTIONS[step]
            states=states_at(i,self.changed)
            for role in roles:
                self.live(authorized)
                require(self.inventory(i,states)==ids,"private_upgrade_effect_inventory")
                self.action(lifecycle.effect(verb,role,ids[role]))
                states[role]="running" if verb=="start" else "exited"
                require(self.inventory(i,states)==ids,"private_upgrade_effect_state")

    def observe(self,journal,step,binding,authorized):
        require(binding==self.binding,"private_upgrade_binding")
        self.live(authorized)
        count=STEPS.index(step)+1
        ids=self.inventory(count)
        self.boundary(count,ids)
        if step=="switch_runtime":
            require(journal.read()["receipts"][PAIR]["evidence_sha256"]==self.pair(),
                    "private_upgrade_pair_changed")
        return self.receipt(step,ids,journal.read())


def execute(state_dir,raw,signature,key,pin,expected,adapter,*,publisher_pin,custody_pin,
            resume=False,clock=lambda:int(time.time()),before_begin=None,isolation_check=None):
    require(type(resume) is bool and adapter.expected==expected,"private_upgrade_execute_binding")
    require((before_begin is None and isolation_check is None)
            or (callable(before_begin) and callable(isolation_check)),"private_upgrade_isolation_hooks")
    require(all(txn.match(HEX,x) and x!="0"*64 for x in (pin,publisher_pin,custody_pin))
            and len({pin,publisher_pin,custody_pin})==3,"private_upgrade_separate_authorities")
    permit=verify(raw,signature,key,pin,expected,clock())
    isolated=False
    def authorized():
        require(permit["issued_at"]<=clock()<permit["expires_at"],"private_upgrade_permit_expiry")
        if isolated:
            require(isolation_check() is True,"private_upgrade_isolation_lost")
        return True
    b=adapter.binding
    with txn.locked(state_dir) as journal:
        current=journal.read()
        require(current is not None,"private_upgrade_controller_missing")
        if current["transaction_id"]!=b[0]:
            require(not resume and current["transaction_id"]==expected["previous_transaction_id"]
                    and current["phase"]=="committed" and current["operation"] in txn.RUNNING_OPERATIONS,
                    "private_upgrade_predecessor")
            adapter.live(authorized)
            require(adapter.prior_check(journal,current) is True,"private_upgrade_prior")
            adapter.boundary(0,adapter.inventory(0))
            authorized()
            if before_begin is not None:
                def initial_gate():
                    require(journal.read()==current and current["deployment_id"]==b[1]
                            and current["manifest_sha256"]==b[2],"private_upgrade_isolation_predecessor")
                    txn.require_backup_clear(journal.directory)
                    require(txn.archive_record(journal.directory,b[0]) is None,
                            "private_upgrade_isolation_replay")
                    prior=txn.archive_record(journal.directory,current["transaction_id"])
                    require(prior is None or prior==current,"private_upgrade_isolation_archive")
                    floor=txn.release_floor(journal.directory,current)
                    require(floor is None or floor==(expected["transition"]["old_sequence"],
                            expected["transition"]["old_release_sha256"]),"private_upgrade_isolation_floor")
                    adapter.live(authorized)
                    require(adapter.prior_check(journal,current) is True,"private_upgrade_isolation_prior")
                    adapter.boundary(0,adapter.inventory(0))
                    return authorized()
                require(initial_gate() is True and before_begin(initial_gate) is True,
                        "private_upgrade_isolation_establish")
                isolated=True
                require(initial_gate() is True,"private_upgrade_isolation_final")
            current=journal.begin_upgrade(expected["previous_transaction_id"],*b,expected["transition"])
        else:
            require(resume or current["phase"]=="committed","private_upgrade_resume_required")
            isolated=isolation_check is not None
            authorized()
        adapter.validate(journal,current,authorized)
        if current["phase"]=="pending":
            journal.reconcile(*b,lambda s,x:adapter.observe(journal,s,x,authorized))
        while journal.read()["phase"]=="ready":
            authorized()
            journal.advance(*b,lambda s,x:adapter.apply(journal,s,x,authorized),
                            lambda s,x:adapter.observe(journal,s,x,authorized))
        final=journal.read()
        require(final["phase"]=="committed","private_upgrade_incomplete")
        adapter.validate(journal,final,authorized)
        return final
