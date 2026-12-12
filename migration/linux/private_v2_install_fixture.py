"""Hosted-only signed staged install on the disposable preprovisioned cold clone."""
import json
import os
import secrets
import subprocess
import time
import compose_lifecycle_fixture as base
import compose_plan as plan
import database_identity as db
import deployment_txn as txn
import host_custody
import operation_authorization as auth
import private_runtime_adoption as adoption
import private_install as install
import private_lifecycle_adapter as lifecycle
import release_trust as trust
from offline_pg_identity import observe_clean_cluster
from compose_plan import require, Hold

class LostCreate(Exception):
    pass

def verify_install(root,manifest,images,run,compose,check_inputs,request,source,*,monitored=None):
    project=base.fixture_scope(root,os.environ)
    db_pin=base.verified_db_baseline(root,project)
    directory=root/("monitored-install-controller" if monitored else "private-v2-install-controller")
    directory.mkdir(mode=0o700)
    volume=manifest["pg_volume"]
    query=["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT]
    def inventory(roles):
        require(plan.volume_confirmed(manifest,run) and plan.volume_users(source,run)==set(),"private_install_fixture_volume")
        raw=run(query)
        found={}
        for cid in raw.splitlines():
            item=json.loads(run(["container","inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role in roles and role not in found and item["Id"]==cid,"private_install_fixture_role")
            found[role]=item
        require(set(found)==set(roles),"private_install_fixture_count")
        ids={r:item["Id"] for r,item in found.items()}
        network=None
        if roles:
            network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
        else:
            require(run(["network","ls","-q","--filter","name=^"+plan.PROJECT+"_private$"])=="","private_install_fixture_network")
        require(plan.volume_users(volume,run)==({ids["postgres"]} if roles else set())
                and run(query)==raw,"private_install_fixture_changed")
        check_inputs("private-unix" in roles)
        return found,network
    def snapshot(roles):
        found,network=inventory(roles)
        if monitored and roles:
            import monitored_manifest as m
            return m.verify_install_inventory(monitored["profile"],roles,found,network)
        ids={r:item["Id"] for r,item in found.items()}
        if roles:
            if roles==adoption.ROLES:
                adoption.verify_inventory(manifest,images,found,network)
            else:
                require(roles in (adoption.ROLES[:1],adoption.ROLES[:2]),"private_install_fixture_prefix")
                a=adoption.a
                a._verify_inventory(plan.PROJECT,volume,{r:manifest["inputs"][r.replace("-","_")] for r in a.UIDS},
                    manifest["hosts"],{r:images[r] for r in a.ROLES},found,network,
                    install_prefix=roles,private_admin=True)
        return {"container_ids":ids,"states":{r:found[r]["State"]["Status"] for r in roles},
                "image_ids":{r:found[r]["Image"] for r in roles}}
    def empty():
        require(snapshot(())["container_ids"]=={},"private_install_fixture_not_empty")
        return {}
    def command(args,*,timeout,allow_failure):
        try:
            return run(args,timeout=timeout)
        except subprocess.SubprocessError:
            if allow_failure:
                return None
            raise
    system_id=observe_clean_cluster(volume,images["postgres"],empty,command,
                    deployment_id=manifest["deployment_id"],preprovisioned=True)
    def preprovisioned():
        return observe_clean_cluster(volume,images["postgres"],empty,command,
                    deployment_id=manifest["deployment_id"],preprovisioned=True)==system_id
    def healthy(ids):
        deadline=time.monotonic()+35
        while True:
            try:
                raw=run(["exec",ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi",
                         "-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],timeout=10)
                require(db.verify(raw,db_pin)["system_identifier"]==system_id,"private_install_fixture_database")
                if "origin" in ids:
                    run(["exec",ids["origin"],"/chezhi-server","health-probe"],timeout=5)
                    run(["exec",ids["origin"],"/chezhi-server","db-check","--runtime"],timeout=5)
                if "private-unix" in ids:
                    request(ids)
                return True
            except subprocess.SubprocessError:
                require(time.monotonic()<deadline,"private_install_fixture_health")
                time.sleep(.25)
    host=host_custody.observe_host(run)
    md=lifecycle.digest(["fixture-v2-install",manifest,db_pin])
    rd=lifecycle.digest(["synthetic-v2-image-baseline",images])
    ctx=dict(host_sha256=host["host_sha256"],release_sha256=rd,database_sha256=db_pin,
        manifest_sha256=md,deployment_id=manifest["deployment_id"],transaction_id=secrets.token_hex(16),
        previous_transaction_id=None,operation=install.OP)
    work=root/("monitored-install-keys" if monitored else "v2-install-keys")
    work.mkdir(mode=0o700)
    def openssl(*args):
        return subprocess.run(["/usr/bin/openssl",*map(str,args)],check=True,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=10).stdout
    pins={}
    for name in (("operator",) if monitored else ("operator","publisher","custody")):
        openssl("genpkey","-algorithm","ED25519","-out",work/(name+".key"))
        pub=openssl("pkey","-in",work/(name+".key"),"-pubout","-outform","DER")
        pins[name]=trust.sha(pub)
        if name=="operator":
            key=pub
    if monitored:
        from monitored_install_fixture import prepare_review
        review,profile,render=prepare_review(root,manifest,images,run,compose,host,pins["operator"],monitored)
        md,rd=profile.manifest_sha256,profile.data["release_sha256"]
        ctx.update(manifest_sha256=md,release_sha256=rd)
        monitored["profile"]=profile
    now=int(time.time())
    raw=json.dumps(dict(schema=auth.SCHEMA,**ctx,issued_at=now-1,expires_at=now+899)).encode()
    (work/"permit").write_bytes(raw)
    sig=openssl("pkeyutl","-sign","-inkey",work/"operator.key","-rawin","-in",work/"permit")
    effects=[]
    def adapter(interrupt):
        def create(args):
            effects.append(tuple(args))
            run(compose+args,timeout=120)
            if interrupt and args[-1]=="origin":
                raise LostCreate()
        def live(expected):
            return expected==ctx and host_custody.observe_host(run)==host and plan.volume_users(source,run)==set()
        if monitored:
            return create,live
        return install.Adapter(ctx,manifest,images,snapshot=snapshot,create=create,
                    verify_trust=live,preprovisioned=preprovisioned,healthy=healthy)
    def execute(a,resume=False,signature=sig):
        if monitored:
            import monitored_install as bridge
            from private_unix_fixture import root_command
            def directory_check():
                root_command("/usr/bin/python3","-B","-c",
                    "import sys; sys.path.insert(0,sys.argv[1]); import monitored_manifest as m; assert m.verify_directories()",
                    monitored["here"])
                return True
            return bridge.execute(str(directory),raw,signature,key,pins["operator"],ctx,review=review,
                observe_inventory=inventory,render=render,create=a[0],
                live_trust=lambda expected,p: a[1](expected) and p==profile and
                    all(run(["image","inspect","--format","{{.Id}}",tag])==images[role]
                        for role,tag in monitored["actual"].items()),
                preprovisioned=preprovisioned,healthy=healthy,directory_check=directory_check,resume=resume)
        return install.execute(str(directory),raw,signature,key,pins["operator"],ctx,a,
            publisher_pin=pins["publisher"],custody_pin=pins["custody"],resume=resume)
    try:
        execute(adapter(False),signature=bytes([sig[0]^1])+sig[1:])
    except Hold as exc:
        require(str(exc)=="release_signature_invalid","private_install_fixture_invalid_signature")
    else:
        require(False,"private_install_fixture_invalid_accepted")
    require(not effects and empty()=={},"private_install_fixture_negative_effect")
    try:
        execute(adapter(True))
    except LostCreate:
        pass
    else:
        require(False,"private_install_fixture_interrupt_missing")
    with txn.locked(str(directory)) as j:
        pending=j.read()
        require(pending["phase"]=="pending" and install.STEPS[len(pending["receipts"])]=="create_origin","private_install_fixture_pending")
    before=list(effects)
    try:
        execute(adapter(False))
    except Hold as exc:
        require(str(exc)=="operation_authorization_resume_required","private_install_fixture_resume_hold")
    else:
        require(False,"private_install_fixture_replay_accepted")
    require(effects==before,"private_install_fixture_replay_effect")
    final=execute(adapter(False),True)
    ids=snapshot(adoption.ROLES)["container_ids"]
    require(install.verify_anchor(final,ids,images,db_pin,rd) and len(effects)==3
            and len(set(effects))==3,"private_install_fixture_commit")
    require(execute(adapter(False))==final and len(effects)==3,"private_install_fixture_committed_replay")
    if monitored:
        # Only ephemeral hosted evidence; no production signer keys.
        monitored.update(review=review,install_context=ctx,install_permit=(raw,sig),operator_key=key)
    print("U3_REAL_MONITORED_SIGNED_INSTALL_RESUME_NO_REPLAY PASS" if monitored else
          "L4_V2_REAL_SIGNED_PREPROVISIONED_INSTALL_RESUME_NO_REPLAY PASS",flush=True)
    return directory,md,rd,ctx["transaction_id"]
