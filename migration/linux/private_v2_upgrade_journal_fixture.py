"""Hosted-only fresh pair and durable V2 upgrade with lost switch receipt."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

import compose_lifecycle_fixture as base
import deployment_txn as txn
import private_upgrade_driver as driver
import private_upgrade as upgrade
import private_lifecycle_adapter as lifecycle
import host_custody
import release_trust as trust
from compose_plan import require, Hold
from private_unix_fixture import root_command


class LostSwitch(Exception):
    pass


def verify_durable_upgrade(root,old,new,old_release,new_release,old_ids,images,new_images,
                           run,inspect,offline,online,compose,env,check_inputs,request,candidate,db_pin,system_id):
    base.fixture_scope(root,os.environ)
    directory=root/"private-v2-upgrade-controller"
    directory.mkdir(mode=0o700)
    md=lifecycle.digest(["fixture-v2-upgrade",old,old_ids,db_pin])
    def snapshot(after=False):
        return inspect(new,new_images) if after else inspect(old,images)
    def healthy(count,ids,*,after=None):
        if after is None:
            after=count>driver.SWITCH
        s=snapshot(after)["states"]
        check_inputs(s["private-unix"]=="running")
        if s["postgres"]!="running":
            offline(new if after else old,new_images if after else images,ids)
            return True
        deadline=time.monotonic()+30
        while True:
            try:
                require(online(ids)==system_id,"private_v2_upgrade_db_changed")
                if s["origin"]=="running":
                    run(["exec",ids["origin"],"/chezhi-server","health-probe"],timeout=5)
                break
            except subprocess.SubprocessError:
                require(time.monotonic()<deadline,"private_v2_upgrade_readiness")
                time.sleep(.25)
        if s["private-unix"]=="running":
            request(ids)
        return True
    # The pre-start switchback replaced the old origin ID, so the prior
    # lifecycle journal cannot be silently rebound. A separate hosted-only
    # anchor is established by real stop/start with the reviewed restored IDs.
    previous=None
    for op in ("stop","start"):
        b=(secrets.token_hex(16),old["deployment_id"],md)
        worker=lifecycle.Adapter(binding=b,operation=op,ids=old_ids,images=images,
            identity_digest=db_pin,snapshot=snapshot,action=lambda args:run(args,timeout=55),
            observe_boundary=lambda step:healthy(0,old_ids,after=False))
        from controller_executor import drive
        with txn.locked(str(directory)) as journal:
            if previous is None:
                journal.begin(*b,op)
            else:
                journal.begin_next(previous,*b,op)
            anchor=drive(journal,b,op,apply=worker.apply,observe=worker.observe,
                         validate_context=worker.validate_context)
            previous=b[0]
    def prior_check(journal,record):
        require(record==anchor,"private_v2_upgrade_anchor")
        cursor=record
        while cursor is not None:
            b=tuple(cursor[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
            w=lifecycle.Adapter(binding=b,operation=cursor["operation"],ids=old_ids,images=images,
                identity_digest=db_pin,snapshot=snapshot,action=lambda _:None,observe_boundary=lambda _:False)
            require(all(r["evidence_sha256"]==w.receipt(r["step"]) for r in cursor["receipts"]),
                    "private_v2_upgrade_anchor_receipt")
            p=cursor.get("previous_transaction_id")
            if p is None:
                require(cursor["operation"]=="stop","private_v2_upgrade_anchor_root")
                break
            predecessor=txn.archive_record(journal.directory,p)
            require(txn.predecessor_matches(predecessor,cursor),"private_v2_upgrade_anchor_lineage")
            cursor=predecessor
        return True
    tid=secrets.token_hex(16)
    trans=dict(old_release_sha256=lifecycle.digest(old_release),new_release_sha256=lifecycle.digest(new_release),
        new_manifest_sha256=lifecycle.digest(["fixture-v2-upgrade",new,db_pin]),
        old_sequence=1,new_sequence=2,compatibility_sha256=lifecycle.digest(["synthetic-compatibility",old,new]))
    host=host_custody.observe_host(run)
    expected=dict(host_sha256=host["host_sha256"],database_sha256=db_pin,system_identifier=system_id,
        deployment_id=old["deployment_id"],transaction_id=tid,previous_transaction_id=previous,
        old_manifest_sha256=md,old_ids=old_ids,transition=trans)
    work=root/"v2-upgrade-keys"
    work.mkdir(mode=0o700)
    def openssl(*args):
        return subprocess.run(["/usr/bin/openssl",*map(str,args)],check=True,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,timeout=10).stdout
    pins={}
    for name in ("operator","publisher","custody"):
        openssl("genpkey","-algorithm","ED25519","-out",work/(name+".key"))
        pub=openssl("pkey","-in",work/(name+".key"),"-pubout","-outform","DER")
        pins[name]=trust.sha(pub)
        if name=="operator":
            key=pub
    now=int(time.time())
    raw=json.dumps(dict(schema=driver.SCHEMA,**expected,issued_at=now-1,expires_at=now+899),
                   sort_keys=True,separators=(",",":")).encode()
    (work/"permit").write_bytes(raw)
    sig=openssl("pkeyutl","-sign","-inkey",work/"operator.key","-rawin","-in",work/"permit")
    def no_writers():
        s=snapshot()["states"]
        require(s==dict(postgres="running",**{r:"exited" for r in driver.ROLES[1:]}),
                "private_v2_upgrade_not_quiesced")
        require(online(old_ids)==system_id,"private_v2_upgrade_capture_identity")
        return run(["exec",old_ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi","-Atqc",
            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
            "AND pid<>pg_backend_pid() AND backend_type='client backend'"])=="0"
    capture,pair_observe=build_pair_callbacks(root,old_ids,run,no_writers,system_id,
        prefix="v2",marker="L4_V2_REAL_FRESH_QUIESCED_PAIR_AND_PG18_REHEARSAL")
    effects=[]
    def action(args):
        effects.append(tuple(args))
        run(args,timeout=55)
    def switch(args):
        effects.append(tuple(args))
        prior=env["CHEZHI_ORIGIN_IMAGE"]
        try:
            env["CHEZHI_ORIGIN_IMAGE"]=candidate
            run(compose+args,timeout=90)
        finally:
            env["CHEZHI_ORIGIN_IMAGE"]=prior
    def live(ctx):
        return (ctx==expected and host_custody.observe_host(run)==host
                and run(["image","inspect","--format","{{.Id}}",candidate])==new_images["origin"])
    def adapter(interrupt):
        def do_switch(args):
            switch(args)
            if interrupt:
                raise LostSwitch()
        return driver.Adapter(expected,old,new,old_release,new_release,snapshot=snapshot,
            action=action,switch=do_switch,verify_trust=live,prior_check=prior_check,healthy=healthy,
            no_writers=no_writers,pair_capture=capture,pair_observe=pair_observe)
    def execute(a,resume):
        return driver.execute(str(directory),raw,sig,key,pins["operator"],expected,a,
                              publisher_pin=pins["publisher"],custody_pin=pins["custody"],resume=resume)
    try:
        execute(adapter(True),False)
    except LostSwitch:
        pass
    else:
        require(False,"private_v2_upgrade_interruption_missing")
    with txn.locked(str(directory)) as journal:
        pending=journal.read()
        require(pending["phase"]=="pending" and len(pending["receipts"])==driver.SWITCH,
                "private_v2_upgrade_pending_switch")
    count=len(effects)
    try:
        execute(adapter(False),False)
    except Hold as exc:
        require(str(exc)=="private_upgrade_resume_required","private_v2_upgrade_unexpected_hold")
    else:
        require(False,"private_v2_upgrade_replay_allowed")
    require(len(effects)==count,"private_v2_upgrade_unapproved_effect")
    committed=execute(adapter(False),True)
    require(committed["phase"]=="committed" and len(effects)==11
            and sum(1 for e in effects if e[0]=="up")==1
            and upgrade.rollback_policy(committed)["state"]=="forward_recovery_only",
            "private_v2_upgrade_commit")
    current=snapshot(True)["container_ids"]
    require(online(current)==system_id and current["postgres"]==old_ids["postgres"],
            "private_v2_upgrade_final_identity")
    request(current)
    print("L4_V2_REAL_FORWARD_SWITCH_SAME_DB_AND_MTLS PASS",flush=True)
    print("L4_V2_PENDING_START_FORWARD_ONLY_POLICY PASS",flush=True)
    print("L4_V2_REAL_SIGNED_DURABLE_UPGRADE_NO_SWITCH_REPLAY PASS",flush=True)
    from private_v2_activation_fixture import verify_activation
    verify_activation(root,directory,committed,expected,current,new_images,images,
        snapshot,healthy,run,host,pins,key,openssl,work,db_pin,system_id)

def build_pair_callbacks(root,old_ids,run,no_writers,system_id,*,prefix,marker):
    """Shared hosted-only real pair capture/rehearsal, never production custody."""
    require(prefix in ("v2","monitored-upgrade"),"fixture_pair_prefix")
    pair_meta=root/(prefix+"-pair-meta.json")
    pair_root=root/(prefix+"-maintenance-pair")
    report_path=root/(prefix+"-restore-report.json")
    def capture(binding):
        require(no_writers() and not pair_meta.exists() and not pair_root.exists(),
                "private_v2_pair_capture_precondition")
        frozen=int(time.time())
        pair_id=time.strftime("%Y%m%dT%H%M%SZ",time.gmtime(frozen))+"-"+binding[0][:16]
        pair_root.mkdir(mode=0o700)
        root_command("/usr/bin/chown","65535:65535",pair_root)
        result=run(["run","--rm","--pull","never","--network","container:"+old_ids["postgres"],
             "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--memory","256m",
             "--pids-limit","64","--tmpfs","/var/lib/postgresql:rw,noexec,nosuid,nodev,size=1m",
             "--mount",f"type=bind,src={root/'m14-input'},dst=/backup-input,readonly",
             "--mount",f"type=bind,src={pair_root},dst=/pairs",
             "--env","CHEZHI_MODE=server","--env","CHEZHI_CARD_RECOVERY=production",
             "--env","CHEZHI_DATABASE_URL_FILE=/backup-input/migration-url",
             "--env","CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/backup-input/active",
             "chezhi-l2-paired-backup:ci","db-card-recovery-pair","chezhi","/pairs",pair_id,
             "/usr/local/bin/pg_dump","/usr/local/bin/pg_restore","/backup-input/pgpass"],timeout=90)
        import re
        matched=re.fullmatch(r"PAIRED_BACKUP_CREATED\s+manifest_sha256=([0-9a-f]{64})",result)
        require(matched is not None and no_writers(),"private_v2_pair_capture")
        digest=matched[1]
        rehearsal="chezhi-l2-paired-rehearsal:ci"
        uid=run(["run","--rm","--pull","never","--network","none","--entrypoint","id",rehearsal,"-u"])
        gid=run(["run","--rm","--pull","never","--network","none","--entrypoint","id",rehearsal,"-g"])
        require(uid.isdecimal() and gid.isdecimal() and int(uid)>0 and int(gid)>0,
                "private_v2_rehearsal_identity")
        received=root/(prefix+"-rehearsal-pair")
        keys=root/(prefix+"-rehearsal-keys")
        scratch=root/(prefix+"-rehearsal-scratch")
        for path in (received,keys,scratch):
            path.mkdir(mode=0o700)
        root_command("/usr/bin/cp","-a",pair_root/pair_id,received/pair_id)
        root_command("/usr/bin/cp",root/"m14-input/active",keys/"active")
        root_command("/usr/bin/chmod","0600",keys/"active")
        root_command("/usr/bin/chown","-R",uid+":"+gid,received,keys,scratch)
        binary=root/(prefix+"-rehearsal-expected-server")
        run(["cp",old_ids["origin"]+":/chezhi-server",str(binary)])
        binary_sha=hashlib.sha256(binary.read_bytes()).hexdigest()
        binary.unlink()
        output=run(["run","--rm","--pull","never","--network","none","--read-only",
            "--cap-drop","ALL","--security-opt","no-new-privileges","--memory","384m","--pids-limit","128",
            "--tmpfs","/var/lib/postgresql:rw,noexec,nosuid,nodev,size=1m",
            "--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            "--mount",f"type=bind,src={received},dst=/received,readonly",
            "--mount",f"type=bind,src={keys},dst=/keys,readonly",
            "--mount",f"type=bind,src={scratch},dst=/scratch",
            rehearsal,"/received",pair_id,digest,"/keys","/chezhi-server",binary_sha,"/scratch","server"],timeout=120)
        report_path.write_text(output)
        require(not root_command("/usr/bin/ls","-A",scratch).strip() and no_writers(),
                "private_v2_rehearsal_source_changed")
        # Only synthetic fixture metadata, not independent off-device custody.
        pair_meta.write_text(json.dumps(dict(pair_id=pair_id,digest=digest,frozen=frozen,binary=binary_sha,
            report_sha=hashlib.sha256(report_path.read_bytes()).hexdigest())))
        pair_meta.chmod(0o600)
        report_path.chmod(0o600)
        print(marker+" PASS",flush=True)
    def pair_observe(binding):
        meta=json.loads(trust.read_regular(pair_meta,8192,private=True))
        raw=trust.read_regular(report_path,16384,private=True)
        report=json.loads(raw)
        require(hashlib.sha256(raw).hexdigest()==meta["report_sha"]
            and report["schema"]=="chezhi.pair.rehearsal-evidence.v1"
            and report["pair_id"]==meta["pair_id"] and report["manifest_sha256"]==meta["digest"]
            and report["server_binary_sha256"]==meta["binary"] and report["postgres_major"]==18
            and report["database"]=="chezhi" and set(report["checks"])=={
                "native_database_restore","ordinary_data_and_sequences_equal","deployment_identity_and_grants",
                "vault_restore_and_authentication","expected_inventory_equality"}
            and all(x is True for x in report["checks"].values())
            and report["ordinary_tables"]>0 and report["ordinary_rows"]>0,"private_v2_restore_evidence")
        result=root_command("/usr/bin/env","PYTHONDONTWRITEBYTECODE=1","/usr/bin/python3",
            Path(__file__).resolve().with_name("upgrade_backup_gate.py"),"--root",pair_root,
            "--pair-id",meta["pair_id"],"--pair-sha256",meta["digest"],"--transaction-id",binding[0],
            "--deployment-id",binding[1],"--manifest-sha256",binding[2],"--system-id",system_id,
            "--observed-system-id",system_id,"--frozen-at",meta["frozen"])
        data=json.loads(result)
        require(data["state"]=="local_pair_verified","private_v2_pair_hold")
        return txn.record_digest([data["evidence_sha256"],meta["report_sha"]])
    return capture,pair_observe
