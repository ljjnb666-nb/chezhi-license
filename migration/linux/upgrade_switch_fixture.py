"""Hosted-only durable full upgrade rehearsal; not production rotation.

The canonical journal archives the verified predecessor in the disposable
hosted project; the outer shell supplies the actual M14 fresh pair and
networkless restore report between journal steps.
Candidate origin is metadata-only, not a new business version.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import compose_lifecycle_fixture as base
from compose_install_fixture import Install
import deployment_txn as txn
import runtime_adoption as adoption
import upgrade_switch as switch
import upgrade_contract as contract
import release_trust as trust
from lifecycle_actions import container_action
from offline_pg_identity import observe_clean_cluster
from compose_plan import Hold, require, exact_keys, IDENTITY, HEX

STEPS=txn.PLANS["upgrade"]
PAIR=STEPS.index("verify_paired_backup")
SWITCH=STEPS.index("switch_runtime")
ROLES=adoption.ROLES
OLD_IMAGES={role:"chezhi-l2-"+role+":ci" for role in ROLES[1:]}
META="upgrade-fixture.json"


def candidate_tag():
    return "chezhi-l2-origin-switch-"+os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]+":ci"


def state_at(count):
    # State after count acknowledged operations.
    states=dict.fromkeys(ROLES,"running")
    if count>STEPS.index("stop_gateways"):
        states.update({"license-gateway":"exited","admin-gateway":"exited"})
    if count>STEPS.index("stop_origin"):
        states["origin"]="exited"
    if count>STEPS.index("stop_database"):
        states["postgres"]="exited"
    if count>SWITCH:
        states["origin"]="created"
    if count>STEPS.index("start_database"):
        states["postgres"]="running"
    if count>STEPS.index("start_origin"):
        states["origin"]="running"
    if count>STEPS.index("start_gateways"):
        states.update({"license-gateway":"running","admin-gateway":"running"})
    return states


class Upgrade:
    def __init__(self,root,meta,pair=None):
        self.f=Install(root)
        self.root=root
        self.meta=meta
        self.pair=pair
        self.old_ids=meta["old_ids"]
        self.old_images=meta["old_images"]
        self.new_images=dict(self.old_images,origin=meta["candidate_id"])
        self.binding=tuple(meta["binding"])
        require(exact_keys(meta,("binding","old_ids","old_images","candidate_id","db_digest","system_id","predecessor"))
                and len(self.binding)==3 and txn.match(IDENTITY,self.binding[0])
                and self.binding[1]==self.f.binding[1] and self.binding[2]==self.f.binding[2]
                and meta["db_digest"]==self.f.trusted_db_digest
                and set(self.old_ids)==set(ROLES) and len(set(self.old_ids.values()))==4
                and all(txn.match(adoption.ID,v) for v in self.old_ids.values())
                and self.old_images==self.f.image_ids
                and txn.match(adoption.IMAGE_ID,meta["candidate_id"])
                and meta["candidate_id"]!=self.old_images["origin"],"upgrade_fixture_meta")
        self.f.system_id=meta["system_id"]
        self.f.images=dict(OLD_IMAGES,postgres=self.f.env["CHEZHI_PG_IMAGE"])
        self.effects=[]
        self.pinned_new_ids=None
        self.verify_candidate()

    def verify_candidate(self):
        require(base.fixture_scope(self.root,os.environ)==self.f.project,"upgrade_fixture_scope")
        require(self.f.run(["image","inspect","--format","{{.Id}}",candidate_tag()])==self.meta["candidate_id"],
                "upgrade_fixture_candidate_changed")

    def inspect(self,count):
        f=self.f
        images=self.new_images if count>SWITCH else self.old_images
        ids=f.run(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+f.project]).splitlines()
        require(len(ids)==4 and len(set(ids))==4 and all(adoption.ID.fullmatch(x) for x in ids),
                "upgrade_fixture_project_inventory")
        containers={}
        for cid in ids:
            item=json.loads(f.run(["container","inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role in ROLES and role not in containers and item["Id"]==cid,"upgrade_fixture_role")
            containers[role]=item
        net=json.loads(f.run(["network","inspect","--format","{{json .}}",f.project+"_private"]))
        volume=json.loads(f.run(["volume","inspect","--format","{{json .}}",f.env["CHEZHI_PG_VOLUME"]]))
        require(volume["Name"]==f.env["CHEZHI_PG_VOLUME"] and volume["Driver"]=="local"
                and volume["Scope"]=="local" and not volume.get("Options")
                and (volume.get("Labels") or {}).get("com.chezhi.fixture-project")==f.project,
                "upgrade_fixture_volume_identity")
        paths={"origin":str(self.root/"runtime"),"license-gateway":str(self.root/"gateway"),
               "admin-gateway":str(self.root/"admin")}
        result=adoption.verify_inventory(f.project,f.env["CHEZHI_PG_VOLUME"],paths,
            {"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},
            images,containers,net,allow_partial=True,allow_upgrade_created=True)
        result["image_ids"]=images
        found=result["container_ids"]
        require(result["states"]==state_at(count),"upgrade_fixture_state")
        require(set(f.run(["ps","-aq","--no-trunc","--filter","volume="+f.env["CHEZHI_PG_VOLUME"]]).splitlines())
                =={self.old_ids["postgres"]},"upgrade_fixture_volume_users")
        if count<=SWITCH:
            require(found==self.old_ids,"upgrade_fixture_old_ids")
        else:
            require(all(found[r]==self.old_ids[r] for r in ROLES if r!="origin") and
                    found["origin"] not in self.old_ids.values(),"upgrade_fixture_replaced_ids")
            if count==SWITCH+1:
                switch.verify_replacement(self.old_ids,result,("origin",),images)
            require(self.pinned_new_ids is None or found==self.pinned_new_ids,
                    "upgrade_fixture_candidate_replaced")
            self.pinned_new_ids=dict(found)
        require(set(f.run(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+f.project]).splitlines())
                ==set(ids),"upgrade_fixture_project_changed")
        f.ids=found
        return found

    def database(self):
        require(self.f.eventually(lambda:self.f.database_identity()==self.meta["system_id"]),
                "upgrade_fixture_database_identity")

    def no_writers(self):
        raw=self.f.run(["exec",self.old_ids["postgres"],"psql","-X","-w","-U","chezhi_migrator",
            "-d","chezhi","-Atqc","SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
            "AND pid<>pg_backend_pid() AND backend_type='client backend'"])
        require(raw=="0","upgrade_fixture_other_clients")

    def offline(self,count):
        ids=self.inspect(count)
        require(all(v!="running" for v in state_at(count).values()),"upgrade_fixture_not_offline")
        def inventory():
            require(self.inspect(count)==ids,"upgrade_fixture_offline_changed")
            return dict.fromkeys(ROLES,"exited")
        require(observe_clean_cluster(self.f.env["CHEZHI_PG_VOLUME"],self.old_images["postgres"],
                inventory,self.f.run)==self.meta["system_id"],"upgrade_fixture_offline_identity")

    def pair_receipt(self):
        require(self.pair is not None,"upgrade_fixture_pair_required")
        pair_id,sha,frozen=self.pair
        require(txn.match(HEX,sha) and type(frozen) is int,"upgrade_fixture_pair_pin")
        report=json.loads(trust.read_regular(self.root/"rehearsal-report.json",16384))
        require(report["schema"]=="chezhi.pair.rehearsal-evidence.v1" and report["pair_id"]==pair_id
                and report["manifest_sha256"]==sha and report["postgres_major"]==18
                and report["database"]=="chezhi" and exact_keys(report["checks"],(
                "native_database_restore","ordinary_data_and_sequences_equal","deployment_identity_and_grants",
                "vault_restore_and_authentication","expected_inventory_equality"))
                and all(x is True for x in report["checks"].values()),"upgrade_fixture_restore_report")
        # The pair is owned by the isolated worker (65535). The hosted runner
        # uses the same sudo readonly verification as the existing shell test.
        p=subprocess.run(["sudo","env","PYTHONDONTWRITEBYTECODE=1","python3",
                str(Path(__file__).resolve().with_name("upgrade_backup_gate.py")),
                "--root",str(self.root/"m14-upgrade"),"--pair-id",pair_id,"--pair-sha256",sha,
                "--transaction-id",self.binding[0],"--deployment-id",self.binding[1],
                "--manifest-sha256",self.binding[2],"--system-id",self.meta["system_id"],
                "--observed-system-id",self.meta["system_id"],"--frozen-at",str(frozen)],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                timeout=60,check=True)
        result=json.loads(p.stdout)
        require(result["state"]=="local_pair_verified" and txn.match(HEX,result["evidence_sha256"]),
                "upgrade_fixture_pair_hold")
        return result["evidence_sha256"]

    def receipt(self,step,ids):
        if step=="verify_paired_backup":
            return self.pair_receipt()
        return base.digest([self.binding,step,self.meta,ids])

    def revalidate(self,record):
        require(record["operation"]=="upgrade" and
                tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding,
                "upgrade_fixture_binding")
        count=len(record["receipts"])+(record["phase"]=="pending")
        ids=self.inspect(count)
        for i,item in enumerate(record["receipts"]):
            expected=self.old_ids if i<SWITCH else ids
            require(item["evidence_sha256"]==self.receipt(item["step"],expected),
                    "upgrade_fixture_receipt_changed")
        if state_at(count)["postgres"]=="running":
            self.database()
            if state_at(count)["origin"]=="exited":
                self.no_writers()
        else:
            self.offline(count)
        return ids

    def apply(self,step,binding):
        require(binding==self.binding,"upgrade_fixture_binding")
        self.verify_candidate()
        i=STEPS.index(step)
        ids=self.inspect(i)
        self.effects.append(step)
        actions={"stop_gateways":("stop",tuple(reversed(ROLES[2:]))),
                 "stop_origin":("stop",("origin",)),"stop_database":("stop",("postgres",)),
                 "start_database":("start",("postgres",)),"start_origin":("start",("origin",)),
                 "start_gateways":("start",ROLES[2:])}
        if step=="switch_runtime":
            self.offline(i)
            self.pair_receipt()
            self.f.env["CHEZHI_ORIGIN_IMAGE"]=candidate_tag()
            self.f.run(self.f.compose+switch.switch_args(("origin",)),timeout=120)
        elif step in actions:
            if step=="stop_database":
                self.no_writers()
                self.pair_receipt()
            if step=="start_database":
                self.offline(i)
            verb,roles=actions[step]
            for role in roles:
                self.f.run(container_action(verb,role,ids[role]),timeout=55)

    def observe(self,step,binding):
        require(binding==self.binding,"upgrade_fixture_binding")
        count=STEPS.index(step)+1
        ids=self.inspect(count)
        if step in ("verify_identity","verify_database","start_database"):
            self.database()
        if step in ("verify_writers_quiesced","verify_paired_backup"):
            self.database()
            self.no_writers()
        if step in ("stop_database","verify_stopped","switch_runtime"):
            self.offline(count)
        if step in ("start_origin","verify_origin"):
            require(self.f.eventually(lambda:self.f.run(["exec",ids["origin"],"/chezhi-server","health-probe"],
                    allow_failure=True) is not None),"upgrade_fixture_origin_health")
            require(self.f.run(["exec",ids["origin"],"/chezhi-server","db-check","--runtime"]) is not None,
                    "upgrade_fixture_origin_db")
        if step in ("start_gateways","verify_gateways"):
            require(self.f.eventually(lambda:self.f.gateway_status(False)=="404" and
                    self.f.gateway_status(True)=="403"),"upgrade_fixture_gateway_health")
            self.database()
        return self.receipt(step,ids)


def prepare(root,tid):
    f=base.Fixture(root)
    require(txn.match(IDENTITY,tid),"upgrade_fixture_transaction")
    with txn.locked(str(root/"controller")) as original:
        base.verify_install_lineage(f,original)
        predecessor=original.read()
        require(predecessor["phase"]=="committed" and predecessor["operation"]=="start",
                "upgrade_fixture_predecessor")
        subprocess.run(base.DOCKER+["build","--network","none","--pull=false","-t",candidate_tag(),"-"],
                       input=b"FROM chezhi-l2-origin:ci\nLABEL com.chezhi.fixture-switch=1\n",
                       env=f.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=60)
        meta=dict(binding=[tid,f.deployment_id,f.manifest],old_ids=f.ids,old_images=f.image_ids,
                  candidate_id=f.run(["image","inspect","--format","{{.Id}}",candidate_tag()]),
                  db_digest=f.trusted_db_digest,system_id=f.system_id,predecessor=predecessor)
        a=Upgrade(root,meta)
        txn.save_private_json(original.directory,meta,META)
        original.begin_upgrade(predecessor["transaction_id"],*a.binding,transition(meta))
        for _ in range(PAIR):
            original.advance(*a.binding,a.apply,a.observe)
        require(original.read()["phase"]=="ready" and len(original.read()["receipts"])==PAIR,
                "upgrade_fixture_pair_boundary")
    print("compose_upgrade_journal_quiesced_before_pair PASS",flush=True)


def transition(meta):
    # Synthetic release identities for this metadata-only hosted candidate.
    # Production must use verified signed release and compatibility digests.
    images=meta["old_images"]
    candidate=dict(images,origin=meta["candidate_id"])
    return dict(old_release_sha256=base.digest(images),
                new_release_sha256=base.digest(candidate),
                new_manifest_sha256=base.digest(["fixture-manifest",meta["binding"][1],candidate]),
                old_sequence=1,new_sequence=2,compatibility_sha256=base.digest(["fixture-compat",meta]))


def finish(root,pair,resume):
    path=root/"controller"
    meta=json.loads(trust.read_regular(path/META,16384,private=True))
    a=Upgrade(root,meta,pair)
    with txn.locked(str(path)) as journal:
        require(txn.archive_record(journal.directory,meta["predecessor"]["transaction_id"])==meta["predecessor"],
                "upgrade_fixture_predecessor_changed")
        record=journal.read()
        require(record.get("upgrade_transition")==transition(meta) and
                record.get("previous_transaction_id")==meta["predecessor"]["transaction_id"],
                "upgrade_fixture_transition_changed")
        ids=a.revalidate(record)
        if resume:
            require(record["phase"]=="pending" and len(record["receipts"])==SWITCH,
                    "upgrade_fixture_resume_boundary")
            def reject(*_):
                raise AssertionError("pending upgrade replayed")
            try:
                journal.advance(*a.binding,reject,reject)
            except Hold as exc:
                require(str(exc)=="journal_pending_requires_reconciliation","upgrade_fixture_replay_hold")
            else:
                raise Hold("upgrade_fixture_replay_accepted")
            journal.reconcile(*a.binding,a.observe)
            require(not a.effects and a.inspect(SWITCH+1)==ids,"upgrade_fixture_switch_replayed")
            print("compose_upgrade_switch_observe_without_replay PASS",flush=True)
        else:
            require(record["phase"]=="ready" and len(record["receipts"])==PAIR,
                    "upgrade_fixture_finish_boundary")
            def lost_ack(step,binding):
                a.apply(step,binding)
                if step=="switch_runtime":
                    raise InterruptedError("hosted lost switch acknowledgement")
            try:
                while journal.read()["phase"]=="ready":
                    journal.advance(*a.binding,lost_ack,a.observe)
            except InterruptedError:
                pending=journal.read()
                require(pending["phase"]=="pending" and len(pending["receipts"])==SWITCH,
                        "upgrade_fixture_pending_switch")
                a.offline(SWITCH+1)
                print("compose_upgrade_offline_application_switch PASS",flush=True)
            else:
                raise Hold("upgrade_fixture_interruption_missing")
            return
        while journal.read()["phase"]=="ready":
            journal.advance(*a.binding,a.apply,a.observe)
        committed=journal.read()
        require(committed["phase"]=="committed" and a.revalidate(committed)==ids
                and contract.rollback_policy(committed)["state"]=="forward_recovery_only",
                "upgrade_fixture_final_identity")
        require(a.effects==list(STEPS[SWITCH+1:]),"upgrade_fixture_unexpected_effects")
        print("compose_upgrade_restart_same_postgres_and_gateway_health PASS",flush=True)
        require(committed["upgrade_transition"]["new_sequence"]==2 and
                txn.archive_record(journal.directory,meta["predecessor"]["transaction_id"])==meta["predecessor"],
                "upgrade_fixture_archived_transition")
        print("compose_upgrade_full_journal_cold_resume PASS",flush=True)
        print("compose_upgrade_canonical_controller_rotation PASS",flush=True)


if __name__=="__main__":
    try:
        require(len(sys.argv)>=3,"upgrade_fixture_args")
        root=Path(sys.argv[2])
        base.fixture_scope(root,os.environ)
        if sys.argv[1]=="--prepare" and len(sys.argv)==4:
            prepare(root,sys.argv[3])
        elif sys.argv[1] in ("--finish","--resume") and len(sys.argv)==6:
            pair=(sys.argv[3],sys.argv[4],int(sys.argv[5]))
            finish(root,pair,sys.argv[1]=="--resume")
            if sys.argv[1]=="--finish":
                subprocess.run([sys.executable,str(Path(__file__).resolve()),"--resume",*sys.argv[2:]],
                               check=True,timeout=300,stdin=subprocess.DEVNULL)
        else:
            raise Hold("upgrade_fixture_args")
    except Hold as exc:
        print("compose_upgrade_fixture HOLD "+str(exc),file=sys.stderr)
        raise SystemExit(1)
