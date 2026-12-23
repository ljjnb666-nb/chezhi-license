"""Signed same-schema upgrade driver and fixed Docker adapter (candidate).

Trusted host integration must verify signed bundles, compatibility, external
fence, custody, prior lineage and independently capture/rehearse the pair.
No public CLI, ingress mutation, automatic rollback or restore over live data.
"""
import copy
import json
from pathlib import Path
import time

import compose_plan as plan
import deployment_txn as txn
import release_trust as trust
import upgrade_contract as contract
import upgrade_switch as switch
import upgrade_backup_gate as backup
import runtime_adoption as adoption
import database_identity as db
import host_custody as custody
from lifecycle_actions import container_action
from offline_pg_identity import observe_clean_cluster
from compose_plan import Hold, require, exact_keys, unique_object

SCHEMA="chezhi.compose.upgrade-authorization.v1"
CONTEXT=("host_sha256","database_sha256","system_identifier","deployment_id",
         "transaction_id","previous_transaction_id","old_manifest_sha256","old_ids","transition")
STEPS=txn.PLANS["upgrade"]
SWITCH=STEPS.index("switch_runtime")
PAIR=STEPS.index("verify_paired_backup")
ROLES=adoption.ROLES
ACTIONS={"stop_gateways":("stop",tuple(reversed(ROLES[2:]))),
         "stop_origin":("stop",ROLES[1:2]),"stop_database":("stop",ROLES[:1]),
         "start_database":("start",ROLES[:1]),"start_origin":("start",ROLES[1:2]),
         "start_gateways":("start",ROLES[2:])}


def verify_permit(raw,signature,key,key_pin,expected,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192,"cloud_upgrade_permit_size")
    trust.verify_signature(raw,signature,key,key_pin)
    try:
        data=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("cloud_upgrade_permit_json") from None
    require(exact_keys(data,("schema",*CONTEXT,"issued_at","expires_at"))
            and data["schema"]==SCHEMA and exact_keys(expected,CONTEXT)
            and all(data[k]==expected[k] for k in CONTEXT),"cloud_upgrade_permit_binding")
    require(all(txn.match(plan.HEX,data[k]) for k in
                ("host_sha256","database_sha256","old_manifest_sha256"))
            and all(txn.match(plan.IDENTITY,data[k]) for k in
                    ("deployment_id","transaction_id","previous_transaction_id"))
            and data["transaction_id"]!=data["previous_transaction_id"]
            and custody.valid_system_id(data["system_identifier"]),"cloud_upgrade_permit_identity")
    ids=data["old_ids"]
    require(exact_keys(ids,ROLES) and all(txn.match(adoption.ID,v) for v in ids.values())
            and len(set(ids.values()))==4,"cloud_upgrade_permit_ids")
    txn.validate_upgrade_transition(data["transition"],data["old_manifest_sha256"])
    issued,expires=data["issued_at"],data["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,"cloud_upgrade_permit_expiry")
    return data


def states_at(count,changed):
    require(type(count) is int and 0<=count<=len(STEPS),"cloud_upgrade_boundary")
    states=dict.fromkeys(ROLES,"running")
    for i,step in enumerate(STEPS[:count]):
        if step=="switch_runtime":
            states.update(dict.fromkeys(changed,"created"))
        if step in ACTIONS:
            verb,roles=ACTIONS[step]
            states.update(dict.fromkeys(roles,"running" if verb=="start" else "exited"))
    return states


class CloudUpgrade:
    """The production-shaped adapter; caller supplies reviewed trust callbacks."""
    def __init__(self,expected,old_manifest,new_manifest,old_release,new_release,bundle_root,command,
                 *,candidate_check,fence_check,prior_check,pair_capture,pair_context,restore_check,
                 gateway_check,clock=lambda:int(time.time())):
        self.expected=copy.deepcopy(expected)
        self.binding=tuple(expected[k] for k in ("transaction_id","deployment_id","old_manifest_sha256"))
        self.transition=copy.deepcopy(expected["transition"])
        self.old=plan.validate(json.dumps(old_manifest))
        self.new=plan.validate(json.dumps(new_manifest))
        self.old_release=copy.deepcopy(old_release)
        self.new_release=copy.deepcopy(new_release)
        self.old_ids=dict(expected["old_ids"])
        self.new_ids=None
        self.root=Path(bundle_root)
        self.command=command
        self.clock=clock
        require(all(callable(x) for x in (candidate_check,fence_check,prior_check,pair_capture,
                    pair_context,restore_check,gateway_check,clock)),"cloud_upgrade_required_checks")
        self.candidate_check=candidate_check
        self.fence_check=fence_check
        self.prior_check=prior_check
        self.pair_capture=pair_capture
        self.pair_context=pair_context
        self.restore_check=restore_check
        self.gateway_check=gateway_check
        self.changed=tuple(r.replace("_","-") for r in contract.verify_transition(
            self.old,self.new,self.old_release,self.new_release))
        require(self.old["deployment_id"]==self.binding[1]
                and self.old_release["sequence"]==self.transition["old_sequence"]
                and self.new_release["sequence"]==self.transition["new_sequence"],"cloud_upgrade_release_binding")

    def trusted(self):
        require(self.candidate_check(copy.deepcopy(self.expected)) is True
                and self.fence_check() is True,"cloud_upgrade_trust_hold")
        trust.verify_local(self.old_release,self.old,self.command)
        trust.verify_local(self.new_release,self.new,self.command)

    def inventory(self,count,override=None):
        after=count>SWITCH
        manifest,release=(self.new,self.new_release) if after else (self.old,self.old_release)
        result=adoption.collect(manifest,self.command,allow_partial=True,allow_upgrade_created=after)
        ids=result["container_ids"]
        images={r:release["images"][r.replace("-","_")]["image_id"] for r in ROLES}
        require(result["image_ids"]==images and result["states"]==
                (states_at(count,self.changed) if override is None else override),"cloud_upgrade_inventory")
        if after:
            require(exact_keys(ids,ROLES) and len(set(ids.values()))==4
                    and all(txn.match(adoption.ID,v) for v in ids.values())
                    and all(ids[r]==self.old_ids[r] if r not in self.changed
                            else ids[r] not in self.old_ids.values() for r in ROLES),
                    "cloud_upgrade_candidate_ids")
            require(self.new_ids is None or ids==self.new_ids,"cloud_upgrade_candidate_replaced")
            self.new_ids=dict(ids)
        else:
            require(ids==self.old_ids,"cloud_upgrade_old_ids")
        return ids

    def online(self):
        raw=self.command(["exec",self.old_ids["postgres"],"psql","-X","-w","-U","chezhi_migrator",
                          "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",db.QUERY])
        if raw is None:
            return False
        require(db.verify(raw,self.expected["database_sha256"])["system_identifier"]==
                self.expected["system_identifier"],"cloud_upgrade_database_identity")
        return True

    def no_writers(self):
        require(self.online(),"cloud_upgrade_database_unavailable")
        require(self.command(["exec",self.old_ids["postgres"],"psql","-X","-w","-U","chezhi_migrator",
                 "-d","chezhi","-Atqc","SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
                 "AND pid<>pg_backend_pid() AND backend_type='client backend'"])=="0","cloud_upgrade_other_clients")

    def offline(self,count):
        ids=self.inventory(count)
        require(all(v!="running" for v in states_at(count,self.changed).values()),"cloud_upgrade_not_offline")
        def inventory():
            require(self.inventory(count)==ids,"cloud_upgrade_inventory_changed")
            return dict.fromkeys(ROLES,"exited")
        require(observe_clean_cluster(self.old["pg_volume"],self.old_release["images"]["postgres"]["image_id"],
                    inventory,lambda args,**_:self.command(args),deployment_id=self.binding[1])
                ==self.expected["system_identifier"],"cloud_upgrade_offline_identity")

    def healthy(self,count,ids):
        states=states_at(count,self.changed)
        if states["postgres"]=="running":
            require(self.online(),"cloud_upgrade_database_unavailable")
        else:
            self.offline(count)
        if states["origin"]=="running":
            require(self.command(["exec",ids["origin"],"/chezhi-server","health-probe"]) is not None
                    and self.command(["exec",ids["origin"],"/chezhi-server","db-check","--runtime"]) is not None,
                    "cloud_upgrade_origin_health")
        if states["admin-gateway"]=="running":
            require(self.gateway_check(dict(ids)) is True,"cloud_upgrade_gateway_health")

    def pair(self):
        # Independent caller supplies the durable capture identity, not a
        # digest inferred from whatever happens to exist on the host.
        data=self.pair_context(self.binding)
        require(exact_keys(data,("pair_root","pair_id","pair_sha256","frozen_at")),
                "cloud_upgrade_pair_context")
        result=backup.verify(Path(data["pair_root"]),data["pair_id"],data["pair_sha256"],
                  self.binding,self.expected["system_identifier"],self.expected["system_identifier"],
                  data["frozen_at"],self.clock())
        require(self.restore_check(data["pair_sha256"]) is True,"cloud_upgrade_restore_hold")
        return data,result["evidence_sha256"]

    def receipt(self,step,ids,record):
        if step=="verify_paired_backup":
            return self.pair()[1]
        if step=="switch_runtime":
            pair=record["receipts"][PAIR]["evidence_sha256"]
            return txn.record_digest([self.binding,step,self.transition["new_manifest_sha256"],
                    self.old_ids,ids,self.expected["system_identifier"],pair])
        return txn.record_digest([self.binding,step,ids,self.expected["database_sha256"],
                                  self.expected["system_identifier"],self.transition])

    def revalidate(self,journal,record):
        self.trusted()
        require(record["operation"]=="upgrade" and
                tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding
                and record.get("upgrade_transition")==self.transition
                and record.get("previous_transaction_id")==self.expected["previous_transaction_id"],
                "cloud_upgrade_record")
        prior=txn.archive_record(journal.directory,record["previous_transaction_id"])
        require(txn.predecessor_matches(prior,record) and self.prior_check(journal,prior) is True,
                "cloud_upgrade_prior_history")
        count=len(record["receipts"])+(record["phase"]=="pending")
        ids=self.inventory(count)
        for i,item in enumerate(record["receipts"]):
            if i==PAIR:
                # Freshness is mandatory until switch is acknowledged.
                # After that, the fixed switch receipt binds the original pair.
                if len(record["receipts"])<=SWITCH:
                    require(item["evidence_sha256"]==self.pair()[1],"cloud_upgrade_pair_changed")
                continue
            require(item["evidence_sha256"]==self.receipt(item["step"],self.old_ids if i<SWITCH else ids,record),
                    "cloud_upgrade_receipt_changed")
        self.healthy(count,ids)

    def switch_context(self):
        return dict(old_manifest=self.old,new_manifest=self.new,old_release=self.old_release,
                    new_release=self.new_release,old_ids=self.old_ids,
                    new_manifest_sha256=self.transition["new_manifest_sha256"],
                    system_id=self.expected["system_identifier"],command=self.command,
                    fence_check=self.fence_check,candidate_check=lambda:self.candidate_check(copy.deepcopy(self.expected)))

    def apply(self,journal,step,binding,authorized):
        require(binding==self.binding,"cloud_upgrade_binding")
        self.trusted()
        require(authorized(),"cloud_upgrade_authorization")
        i=STEPS.index(step)
        ids=self.inventory(i)
        if step=="verify_paired_backup":
            self.no_writers()
            # Trusted capture/restore worker must fence and persist the pair
            # identity itself. If interrupted, only pair observation follows.
            self.pair_capture(binding)
        elif step=="switch_runtime":
            data,receipt=self.pair()
            require(journal.read()["receipts"][PAIR]["evidence_sha256"]==receipt,"cloud_upgrade_pair_changed")
            switch.apply_switch(journal,binding,**self.switch_context(),**data,now=self.clock(),
                                bundle_root=self.root,restore_check=self.restore_check,
                                authorization_check=authorized)
        elif step in ACTIONS:
            if step=="stop_database":
                self.no_writers()
                require(journal.read()["receipts"][PAIR]["evidence_sha256"]==self.pair()[1],
                        "cloud_upgrade_pair_changed")
            if step=="start_database":
                self.offline(i)
            if step in ("start_origin","start_gateways"):
                self.healthy(i,ids)
            verb,roles=ACTIONS[step]
            states=states_at(i,self.changed)
            for role in roles:
                require(authorized() and self.fence_check() is True,"cloud_upgrade_effect_hold")
                require(self.inventory(i,states)==ids,"cloud_upgrade_effect_inventory")
                require(self.command(container_action(verb,role,ids[role])) is not None,
                        "cloud_upgrade_effect_unconfirmed")
                states[role]="running" if verb=="start" else "exited"
                require(self.inventory(i,states)==ids,"cloud_upgrade_effect_state")

    def observe(self,journal,step,binding,authorized):
        require(binding==self.binding,"cloud_upgrade_binding")
        self.trusted()
        count=STEPS.index(step)+1
        if step=="switch_runtime":
            result=switch.observe_switch(journal,binding,**self.switch_context(),authorization_check=authorized)
            require(result==self.receipt(step,self.inventory(count),journal.read()),"cloud_upgrade_switch_receipt")
            return result
        ids=self.inventory(count)
        if step in ("verify_writers_quiesced","verify_paired_backup"):
            self.no_writers()
        deadline=time.monotonic()+40
        # Startup effects may complete before the service is ready.
        if step in ("start_database","verify_database"):
            while not self.online() and time.monotonic()<deadline:
                time.sleep(.5)
        self.healthy(count,ids)
        return self.receipt(step,ids,journal.read())


def execute(state_dir,raw,signature,key,key_pin,expected,adapter,*,resume=False,
            clock=lambda:int(time.time())):
    """Lock, authorize, rotate, reconcile, and run exactly the fixed upgrade plan."""
    require(type(resume) is bool and adapter.expected==expected,"cloud_upgrade_execute_binding")
    permit=verify_permit(raw,signature,key,key_pin,expected,clock())
    def authorized():
        require(permit["issued_at"]<=clock()<permit["expires_at"],"cloud_upgrade_permit_expiry")
        return True
    binding=adapter.binding
    with txn.locked(state_dir) as journal:
        authorized()
        current=journal.read()
        require(current is not None,"cloud_upgrade_controller_missing")
        if current["transaction_id"]!=binding[0]:
            require(not resume and current["transaction_id"]==expected["previous_transaction_id"]
                    and current["phase"]=="committed" and current["operation"] in txn.RUNNING_OPERATIONS,
                    "cloud_upgrade_predecessor")
            adapter.trusted()
            require(adapter.prior_check(journal,current) is True,"cloud_upgrade_prior_history")
            adapter.healthy(0,adapter.inventory(0))
            authorized()
            current=journal.begin_upgrade(expected["previous_transaction_id"],*binding,expected["transition"])
        else:
            require(resume or current["phase"]=="committed","cloud_upgrade_resume_required")
        adapter.revalidate(journal,current)
        if current["phase"]=="pending":
            authorized()
            journal.reconcile(*binding,lambda s,b:adapter.observe(journal,s,b,authorized))
        while journal.read()["phase"]=="ready":
            authorized()
            journal.advance(*binding,lambda s,b:adapter.apply(journal,s,b,authorized),
                            lambda s,b:adapter.observe(journal,s,b,authorized))
        final=journal.read()
        require(final["phase"]=="committed","cloud_upgrade_incomplete")
        adapter.revalidate(journal,final)
        return final
