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
from types import SimpleNamespace

import cloud_upgrade_adapter as driver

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
    return driver.states_at(count,("origin",))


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

    def inspect(self,count,override=None):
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
        require(result["states"]==(state_at(count) if override is None else override),"upgrade_fixture_state")
        require(set(f.run(["ps","-aq","--no-trunc","--filter","volume="+f.env["CHEZHI_PG_VOLUME"]]).splitlines())
                =={self.old_ids["postgres"]},"upgrade_fixture_volume_users")
        if count<=SWITCH:
            require(found==self.old_ids,"upgrade_fixture_old_ids")
        else:
            require(all(found[r]==self.old_ids[r] for r in ROLES if r!="origin") and
                    found["origin"] not in self.old_ids.values(),"upgrade_fixture_replaced_ids")
            if count==SWITCH+1 and override is None:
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


class AwaitPair(InterruptedError):
    pass


class LostSwitch(InterruptedError):
    pass


def expected(meta):
    tid,dep,manifest=meta["binding"]
    return dict(host_sha256=base.digest(["hosted-only",dep]),database_sha256=meta["db_digest"],
                system_identifier=meta["system_id"],deployment_id=dep,transaction_id=tid,
                previous_transaction_id=meta["predecessor"]["transaction_id"],
                old_manifest_sha256=manifest,old_ids=meta["old_ids"],transition=transition(meta))


class HostedAdapter(driver.CloudUpgrade):
    """Use the real driver, receipt/revalidation and lifecycle effects.

    Only the hosted scope-specific Docker inventory/Compose replacement,
    external pair verification and test trust hooks differ from production.
    Never instantiate this class outside the disposable GitHub runner.
    """
    def __init__(self,helper,*,interrupt_switch=False):
        self.helper=helper
        self.expected=expected(helper.meta)
        self.binding=helper.binding
        self.transition=self.expected["transition"]
        self.old_ids=dict(helper.old_ids)
        self.changed=("origin",)
        self.interrupt_switch=interrupt_switch
        self.effects=[]
        self.clock=lambda:int(time.time())
        self.fence_check=lambda:base.fixture_scope(helper.root,os.environ)==helper.f.project
        self.gateway_check=lambda ids:helper.f.eventually(lambda:
            helper.f.gateway_status(False)=="404" and helper.f.gateway_status(True)=="403")

    def trusted(self):
        self.helper.verify_candidate()
        require(self.fence_check() is True,"upgrade_fixture_scope")
        for role,tag in self.helper.f.images.items():
            require(self.helper.f.run(["image","inspect","--format","{{.Id}}",tag])==
                    self.helper.old_images[role],"upgrade_fixture_source_image_changed")

    def prior_check(self,journal,prior):
        require(journal.live and prior==self.helper.meta["predecessor"],"upgrade_fixture_prior")
        f=self.helper.f
        f.ids=dict(self.old_ids)
        f.deployment_id=self.binding[1]
        f.manifest=self.binding[2]
        # The exact predecessor is either live or archived under this lock;
        # the existing fixture verifier walks its entire historical chain.
        require(journal.read()==prior or
                txn.archive_record(journal.directory,prior["transaction_id"])==prior,
                "upgrade_fixture_prior_archive")
        base.verify_install_lineage(f,SimpleNamespace(read=lambda:prior,directory=journal.directory))
        return True

    def inventory(self,count,override=None):
        return self.helper.inspect(count,override)

    def offline(self,count):
        self.helper.offline(count)

    def command(self,args):
        f=self.helper.f
        if args[0]=="exec" and len(args)>3 and args[2]=="/chezhi-server":
            result=[]
            def probe():
                value=f.run(args,timeout=30,allow_failure=True)
                if value is None:
                    return False
                result[:]=[value]
                return True
            return result[0] if f.eventually(probe) else None
        return f.run(args,timeout=55 if args[0] in ("start","stop") else 45,allow_failure=True)

    def pair(self):
        # The shell has already captured and independently restored the exact
        # fresh pair while the shared controller remains in pending intent.
        return {},self.helper.pair_receipt()

    def pair_capture(self,binding):
        require(binding==self.binding,"upgrade_fixture_pair_binding")
        raise AwaitPair("hosted external capture boundary")

    def apply(self,journal,step,binding,authorized):
        self.effects.append(step)
        if step!="switch_runtime":
            return super().apply(journal,step,binding,authorized)
        self.trusted()
        require(authorized() and binding==self.binding,"upgrade_fixture_switch_authorized")
        self.offline(SWITCH)
        require(journal.read()["receipts"][PAIR]["evidence_sha256"]==self.pair()[1],
                "upgrade_fixture_switch_pair")
        self.helper.f.env["CHEZHI_ORIGIN_IMAGE"]=candidate_tag()
        self.helper.f.run(self.helper.f.compose+switch.switch_args(self.changed),timeout=120)
        self.offline(SWITCH+1)
        if self.interrupt_switch:
            raise LostSwitch("hosted lost switch acknowledgement")

    def observe(self,journal,step,binding,authorized):
        if step!="switch_runtime":
            return super().observe(journal,step,binding,authorized)
        self.trusted()
        require(authorized() and binding==self.binding,"upgrade_fixture_switch_observe")
        self.offline(SWITCH+1)
        return self.receipt(step,self.inventory(SWITCH+1),journal.read())


def run_driver(root,adapter,resume):
    keydir=root/"upgrade-permit"
    raw=trust.read_regular(keydir/"permit",8192,private=True)
    sig=trust.read_regular(keydir/"signature",64,private=True)
    pub=trust.read_regular(keydir/"public.der",44,private=True)
    # Public pin is created only in this isolated runner, not a production pin.
    pin=trust.read_regular(keydir/"pin",64,private=True).decode("ascii")
    return driver.execute(str(root/"controller"),raw,sig,pub,pin,adapter.expected,adapter,resume=resume)


def create_permit(root,context):
    directory=root/"upgrade-permit"
    directory.mkdir(mode=0o700)
    key=directory/"key"
    pub=directory/"public.der"
    raw=directory/"permit"
    sig=directory/"signature"
    def ssl(*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,timeout=10)
    ssl("genpkey","-algorithm","ED25519","-out",str(key))
    ssl("pkey","-in",str(key),"-pubout","-outform","DER","-out",str(pub))
    now=int(time.time())
    raw.write_text(json.dumps(dict(schema=driver.SCHEMA,**context,issued_at=now-1,expires_at=now+899)))
    ssl("pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(raw),"-out",str(sig))
    (directory/"pin").write_text(trust.sha(pub.read_bytes()))
    for path in (raw,pub,sig,directory/"pin"):
        path.chmod(0o600)
    key.unlink()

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
        a=HostedAdapter(Upgrade(root,meta))
        txn.save_private_json(original.directory,meta,META)
        create_permit(root,a.expected)
    try:
        run_driver(root,a,False)
    except AwaitPair:
        with txn.locked(str(root/"controller")) as journal:
            record=journal.read()
            require(record["phase"]=="pending" and len(record["receipts"])==PAIR,
                    "upgrade_fixture_pair_boundary")
    else:
        raise Hold("upgrade_fixture_pair_pause_missing")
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
    a=HostedAdapter(Upgrade(root,meta,pair),interrupt_switch=not resume)
    with txn.locked(str(path)) as journal:
        record=journal.read()
        require(record["phase"]=="pending" and len(record["receipts"])==(SWITCH if resume else PAIR),
                "upgrade_fixture_resume_boundary")
        if resume:
            ids=a.inventory(SWITCH+1)
    if not resume:
        try:
            run_driver(root,a,True)
        except LostSwitch:
            with txn.locked(str(path)) as journal:
                record=journal.read()
                require(record["phase"]=="pending" and len(record["receipts"])==SWITCH,
                        "upgrade_fixture_pending_switch")
            print("compose_upgrade_offline_application_switch PASS",flush=True)
            return
        raise Hold("upgrade_fixture_interruption_missing")
    try:
        run_driver(root,a,False)
    except Hold as exc:
        require(str(exc)=="cloud_upgrade_resume_required","upgrade_fixture_replay_hold")
    else:
        raise Hold("upgrade_fixture_replay_accepted")
    require(not a.effects,"upgrade_fixture_replay_effect")
    committed=run_driver(root,a,True)
    require(committed["phase"]=="committed" and a.inventory(len(STEPS))==ids
            and contract.rollback_policy(committed)["state"]=="forward_recovery_only"
            and a.effects==list(STEPS[SWITCH+1:]),"upgrade_fixture_final_identity")
    with txn.locked(str(path)) as journal:
        require(committed==journal.read() and
                txn.archive_record(journal.directory,meta["predecessor"]["transaction_id"])==meta["predecessor"],
                "upgrade_fixture_archived_transition")
    print("compose_upgrade_switch_observe_without_replay PASS",flush=True)
    print("compose_upgrade_restart_same_postgres_and_gateway_health PASS",flush=True)
    print("compose_upgrade_full_journal_cold_resume PASS",flush=True)
    print("compose_upgrade_canonical_controller_rotation PASS",flush=True)
    print("compose_upgrade_signed_driver_real_lifecycle PASS",flush=True)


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
