"""Hosted-only monitored upgrade continuation of actual root-owned install history.

Real Docker/PG18 backup and isolated restore, signed activation, fixed pin
handoff and receipt, actual signed unit installation and timer publication.
Fixed paths are disposable GitHub-hosted VM bind mounts of fixture inodes.
No production server, external ingress, reboot or remote custody claim.
"""
import copy
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

import cloud_monitoring_contract as monitoring
import cloud_controller_publish as ctl
import cloud_runtime_publish as runtime
import compose_lifecycle_fixture as base
import compose_plan as plan
import database_identity as db
import deployment_txn as txn
import host_custody
import monitored_activation as activation
import monitored_manifest as m
import monitored_operation as op
import monitored_upgrade as upgrade
import operation_authorization as auth
import private_activation as proof
import private_upgrade_driver as driver
import release_trust as trust
from offline_pg_identity import observe_clean_cluster
from private_v2_upgrade_journal_fixture import build_pair_callbacks
from compose_plan import Hold,require

class LostSwitch(Exception):
    pass

def verify_upgrade(root,cfg,old_review,old,previous,system_id,run,*,host):
    host_fence,drain_timers=host
    require(host_fence() is True,"monitored_upgrade_fixture_host")
    require(os.geteuid()==0 and os.getegid()==0 and root.name.startswith("chezhi-l2-real.")
            and root.resolve()==root and root.stat().st_uid==int(os.environ["SUDO_UID"]),
            "monitored_upgrade_fixture_scope")
    old_ids=dict(cfg["ids"])
    ctx=cfg["ctx"]
    anchor=ctx["transaction_id"]
    key=bytes.fromhex(cfg["key"])
    operator_pin=old_review["operator_pin"]
    install_permit=tuple(bytes.fromhex(x) for x in cfg["install_permit"])
    source=cfg["source"]
    env=dict(cfg["env"])
    directory=str(root/"monitored-install-controller")
    work=root/"monitored-publication"
    fence=work/Path(ctl.FENCE).name
    node=work/"node"
    binding=work/Path(ctl.BINDING).name
    pin=work/Path(runtime.PIN).name
    require(old.base["pg_volume"]!=source and plan.volume_users(source,run)==set(),
            "monitored_upgrade_fixture_source")
    candidate="chezhi-monitored-upgrade-"+old.base["deployment_id"]+":ci"
    require(run(["image","ls","-q",candidate])=="" and
            run(["image","inspect","--format","{{.Id}}",env["CHEZHI_ORIGIN_IMAGE"]])==old.images["origin"],
            "monitored_upgrade_fixture_candidate")
    subprocess.run(base.DOCKER+["build","--network","none","--pull=false","-t",candidate,"-"],
        input=("FROM "+env["CHEZHI_ORIGIN_IMAGE"]+"\nLABEL com.chezhi.fixture-monitored-upgrade=1\n").encode(),
        env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=60)
    image=run(["image","inspect","--format","{{.Id}}",candidate])
    require(image!=old.images["origin"],"monitored_upgrade_fixture_new_image")
    def sign(data,role):
        keyfile=(root/"monitored-install-keys/operator.key" if role=="operator"
                 else root/"monitored-review"/(role+".key"))
        raw=json.dumps(data,sort_keys=True,separators=(",",":")).encode()
        result=subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(keyfile),"-rawin",
            "-in","/dev/stdin"],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
        # OpenSSL Ed25519 rawin requires a seekable input on some versions.
        # Use a root-private temporary file instead of relying on pipe sizing.
        if result.returncode!=0:
            import tempfile
            with tempfile.NamedTemporaryFile(prefix="chezhi-fixture-sign-") as stream:
                stream.write(raw);stream.flush()
                result=subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(keyfile),
                    "-rawin","-in",stream.name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                    timeout=10,check=True)
        require(len(result.stdout)==64,"monitored_upgrade_fixture_signature")
        return raw,result.stdout
    release=copy.deepcopy(m.v.parse(old.release_raw))
    release.update(source_commit="b"*40,sequence=release["sequence"]+1)
    reference="fixture-upgraded-origin@"+image
    release["images"]["origin"]=dict(reference=reference,image_id=image)
    rel,rel_sig=sign(release,"publisher")
    manifest=copy.deepcopy(old.data)
    manifest.update(scope=m.UPGRADE_SCOPE,previous_manifest_sha256=old.manifest_sha256,
                    release_sha256=trust.sha(rel))
    manifest["base_manifest"]["images"]["origin"]=reference
    target,target_sig=sign(manifest,"review")
    new_review=dict(old_review,raw=target,signature=target_sig,expected_digest=trust.sha(target),
        expected_release=trust.sha(rel),release_raw=rel,release_signature=rel_sig,
        commit=release["source_commit"],minimum_sequence=release["sequence"])
    compat=txn.record_digest(["fixture-monitored-same-schema",old.manifest_sha256,trust.sha(target)])
    old_checked,new,transition,changed=upgrade.transition(old_review,new_review,compat)
    storage=old.data.get("release_storage")
    require(new.data.get("release_storage")==storage,"monitored_fixture_upgrade_release_mode")
    if storage:
        from monitored_release_storage_fixture import capture, verify_rebuild_restore, verify_release_mount_flags
        version_state=capture(storage)
    require(old_checked==old and changed==("origin",),"monitored_upgrade_fixture_transition")
    expected=dict(host_sha256=ctx["host_sha256"],database_sha256=ctx["database_sha256"],
        system_identifier=system_id,deployment_id=ctx["deployment_id"],transaction_id=secrets.token_hex(16),
        previous_transaction_id=previous,old_manifest_sha256=old.manifest_sha256,old_ids=old_ids,
        transition=transition)
    def permit(schema,context,role="operator"):
        now=int(time.time())
        return sign(dict(schema=schema,**context,issued_at=now-1,expires_at=now+899),role)
    upgrade_permit=permit(driver.SCHEMA,expected)
    isolation_permit=permit(activation.PREUPGRADE_ISOLATION_SCHEMA,expected)
    query=["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT]
    def inventory(profile=None):
        before=run(query)
        found={}
        for cid in before.splitlines():
            item=json.loads(run(["inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role not in found and item["Id"]==cid,"monitored_upgrade_fixture_inventory")
            found[role]=item
        network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
        require(plan.volume_users(source,run)==set()
                and plan.volume_users(old.base["pg_volume"],run)=={old_ids["postgres"]}
                and run(query)==before,"monitored_upgrade_fixture_volume")
        return found,network
    def snapshot(profile,created=False):
        return m.verify_inventory(profile,*inventory(profile),allow_partial=True,allow_upgrade_created=created)
    def online(ids):
        raw=run(["exec",ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi",
            "-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],timeout=10)
        return db.verify(raw,ctx["database_sha256"])["system_identifier"]
    def healthy(count,ids):
        profile=new if count>driver.SWITCH else old
        report=snapshot(profile,count>driver.SWITCH)
        s=report["states"]
        require(report["container_ids"]==ids and
            m.v.verify_private_inputs(profile.base,running=s["private-unix"]=="running"),
            "monitored_upgrade_fixture_health_scope")
        if s["postgres"]=="exited":
            def command(args,*,timeout,allow_failure):
                try:
                    return run(args,timeout)
                except subprocess.SubprocessError:
                    if allow_failure:return None
                    raise
            def stopped():
                observed=snapshot(profile,count>driver.SWITCH)
                require(observed["container_ids"]==ids and all(x in ("exited","created")
                        for x in observed["states"].values()),"monitored_upgrade_fixture_offline_inventory")
                return dict.fromkeys((r for r in driver.ROLES if r!="private-unix"),"exited")
            return observe_clean_cluster(profile.base["pg_volume"],profile.images["postgres"],stopped,command,
                deployment_id=profile.base["deployment_id"])==system_id
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            try:
                require(online(ids)==system_id,"monitored_upgrade_fixture_db_identity")
                if s["origin"]=="running":
                    run(["exec",ids["origin"],"/chezhi-server","health-probe"],timeout=5)
                if s["private-unix"]=="running":
                    from host_probe_fixture import relay_exchange
                    class Probe:pass
                    f=Probe();f.env=env
                    status,_,body=relay_exchange(f,str(root/"probe-admin-ca"),profile.base["hosts"]["admin"],"/login",
                        container=ids["admin-gateway"],identity=(str(root/"private-client-fixture/fixture-other.pem"),
                            str(root/"private-client-fixture/fixture-other.key")))
                    require(status==200 and 'name="login_csrf"' in body,"monitored_upgrade_fixture_mtls")
                return True
            except subprocess.SubprocessError:
                time.sleep(.25)
        return False
    def no_writers():
        require(snapshot(old)["states"]==dict(postgres="running",**{r:"exited" for r in driver.ROLES[1:]})
                and online(old_ids)==system_id,"monitored_upgrade_fixture_quiesced")
        return run(["exec",old_ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi","-Atqc",
            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
            "AND pid<>pg_backend_pid() AND backend_type='client backend'"])=="0"
    capture,pair_observe=build_pair_callbacks(root,old_ids,run,no_writers,system_id,
        prefix="monitored-upgrade",marker="U3_REAL_MONITORED_FRESH_PAIR_AND_PG18_REHEARSAL")
    here=Path(old_review["root"])/"migration/linux"
    compose=["compose","-p",plan.PROJECT,"--env-file","/dev/null","-f",str(here/"compose.runtime-candidate.yml"),
             "-f",str(here/"compose.private-admin-candidate.yml"),"--profile","runtime","--profile","admin"]
    def full(profile):
        bundle=Path(new_review["root"] if profile==new else old_review["root"])
        return compose+[arg for overlay in profile.overlays() for arg in ("-f",str(bundle/overlay))]
    def configured(profile,args):
        current=dict(env)
        current["CHEZHI_ORIGIN_IMAGE"]=candidate if profile==new else env["CHEZHI_ORIGIN_IMAGE"]
        current.pop(m.RELEASE_ENV,None)
        current.update({k:val for k,val in profile.environment().items() if k in (*monitoring.ENV_KEYS,m.RELEASE_ENV)})
        result=subprocess.run(base.DOCKER+args,env=current,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,check=True,timeout=90)
        require(len(result.stdout)<=262144,"monitored_upgrade_fixture_compose_output")
        return result.stdout.decode().strip()
    def render(profile):
        return tuple(json.loads(configured(profile,c+["config","--format","json"])) for c in (compose,full(profile)))
    def trust_live(c,a,b):
        return c==expected and a==old and b==new and host_custody.observe_host(run)["host_sha256"]==ctx["host_sha256"]
    effects=[]
    def action(args):
        effects.append(tuple(args))
        run(args,timeout=55)
    interrupted=False
    def switch(profile,args):
        nonlocal interrupted
        require(profile==new,"monitored_upgrade_fixture_switch_profile")
        effects.append(tuple(args))
        configured(profile,full(profile)+args)
        if not interrupted:
            interrupted=True
            raise LostSwitch()
    fd=os.open(work,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        with ctl.publication_fence(fence,exclusive=True) as locked:
            def isolation():
                require(locked() is True and host_fence() is True
                        and activation._verify_publication_inhibitor_at(fd) is True
                        and activation.verify_systemd_isolation() is True,
                        "monitored_upgrade_fixture_isolation")
                activation._verify_preupgrade_isolation_permit(*isolation_permit,key,operator_pin,
                    expected,int(time.time()))
                return True
            def before_begin(gate):
                def authorized():
                    activation._verify_preupgrade_isolation_permit(*isolation_permit,key,operator_pin,
                        expected,int(time.time()))
                    return locked() is True and gate() is True
                require(activation._persist_publication_inhibitor_at(fd,authorize=authorized),
                        "monitored_upgrade_fixture_persistent_inhibitor")
                require(activation._establish_systemd_isolation(authorized),
                        "monitored_upgrade_fixture_real_isolation")
                print("U3_REAL_SYSTEMD_PERSISTENT_MASK_DRAIN_BEFORE_UPGRADE PASS",flush=True)
                return True
            def execute(resume):
                return upgrade.execute(directory,*upgrade_permit,key,operator_pin,expected,
                    old_review=old_review,new_review=new_review,compatibility_sha256=compat,anchor=anchor,
                    install_permit=install_permit,observe_inventory=inventory,render=render,action=action,
                    switch=switch,live_trust=trust_live,healthy=healthy,no_writers=no_writers,pair_capture=capture,
                    pair_observe=pair_observe,before_begin=before_begin,isolation_check=isolation,resume=resume)
            try:
                execute(False)
            except LostSwitch:
                pass
            else:
                require(False,"monitored_upgrade_fixture_missing_lost_switch")
            with txn.locked(directory) as j:
                pending=j.read()
                require(pending["phase"]=="pending" and len(pending["receipts"])==driver.SWITCH,
                    "monitored_upgrade_fixture_pending")
            saved=list(effects)
            try:
                execute(False)
            except Hold as exc:
                require(str(exc)=="private_upgrade_resume_required","monitored_upgrade_fixture_resume_reason")
            else:
                require(False,"monitored_upgrade_fixture_unapproved_resume")
            require(effects==saved,"monitored_upgrade_fixture_unapproved_effect")
            committed=execute(True)
            require(committed["phase"]=="committed" and len(effects)==11
                    and sum(1 for e in effects if e[0]=="up")==1,"monitored_upgrade_fixture_effect_count")
            ids=snapshot(new)["container_ids"]
            require(ids["postgres"]==old_ids["postgres"] and ids["origin"]!=old_ids["origin"]
                    and all(ids[r]==old_ids[r] for r in driver.ROLES if r!="origin")
                    and healthy(len(driver.STEPS),ids),"monitored_upgrade_fixture_final")
            print("U3_REAL_MONITORED_SIGNED_UPGRADE_LOST_SWITCH_NO_REPLAY PASS",flush=True)
            if storage:
                verify_release_mount_flags(ids["origin"],storage,run,
                    lambda pid: (Path("/proc")/pid/"mountinfo").read_bytes())
                verify_rebuild_restore(root,new,ids,env,version_state)
            aid=secrets.token_hex(16)
            report_sha=txn.record_digest(["hosted-fixture-review",committed,ids])
            data=dict(schema=proof.SCHEMA,host_sha256=ctx["host_sha256"],deployment_id=ctx["deployment_id"],
                activation_id=aid,upgrade_id=committed["transaction_id"],upgrade_record_sha256=txn.record_digest(committed),
                database_sha256=ctx["database_sha256"],system_identifier=system_id,old_ids=old_ids,new_ids=ids,
                old_images=old.images,new_images=new.images,transition=transition,review_report_sha256=report_sha)
            raw,sig=sign(data,"review")
            def live_check(observed,pins):
                return (observed==data and pins["runtime"]["ids"]==ids and isolation()
                        and healthy(len(driver.STEPS),ids))
            args=dict(old_review=old_review,new_review=new_review,compatibility_sha256=compat,expected=expected,
                activation_id=aid,anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
                operator_key=key,ids=ids,review_report_sha256=report_sha,observe_inventory=inventory,
                live_check=live_check)
            active=activation.activate(directory,raw,sig,**args)
            context,_,after=activation._handoff_context(old,new,expected,active,raw,ids)
            hp=permit(activation.CLEANUP_HANDOFF_SCHEMA,context)
            result=activation.handoff(directory,raw,sig,**args,handoff_permit=hp,directory=fd,node_file=node,
                isolation_check=isolation,snapshots_absent=activation.snapshots_absent,cleanup_old=True)
            require(result["pins_durable"] and not result["publication_authorized"] and isolation(),
                    "monitored_upgrade_fixture_handoff")
            context["units_sha256"]=txn.record_digest(activation._reviewed_unit_digests(new))
            rp=permit(activation.RESTORE_PUBLICATION_SCHEMA,context)
        # Do not nest exclusive flock: the fixed host restore adapter acquires
        # the actual bind-mounted operation/publication/journal locks itself.
        def restore_live(observed,pins):
            return observed==data and pins["runtime"]["ids"]==ids and healthy(len(driver.STEPS),ids)
        restore_args=dict(args,live_check=restore_live)
        restored=activation.restore_publication_host(raw,sig,**restore_args,
            restore_permit=rp,fence_check=host_fence)
        require(restored["publication_authorized"] is True and not restored["timers_started"],
                "monitored_upgrade_fixture_actual_restore")
        with txn.locked(directory) as j:
            receipt=activation._read_restore_receipt(j.directory,context,key,operator_pin)
            require(receipt is not None and receipt["phase"]=="committed"
                    and txn.record_digest(receipt)==restored["restore_receipt_sha256"],
                    "monitored_upgrade_fixture_actual_receipt")
        print("U3_REAL_SYSTEMD_SIGNED_RESTORE_AND_COMMITTED_RECEIPT PASS",flush=True)
        timer_context=dict(context,restore_receipt_sha256=txn.record_digest(receipt))
        tp=permit(activation.TIMER_RESTORE_SCHEMA,timer_context)
        timer_args=dict(args,live_check=lambda c,p:c==expected and p==new and healthy(len(driver.STEPS),ids))
        require(activation.snapshots_absent() is True,"monitored_upgrade_fixture_timer_fresh_output")
        not_before=time.monotonic_ns()//1000
        started=activation.resume_publication_timers_host(raw,sig,**timer_args,
            timer_permit=tp,fence_check=host_fence)
        require(started["timers_enabled"] and started["timers_started"],
                "monitored_upgrade_fixture_timer_start")
        from monitored_systemd_fixture import verify_timer_publication
        verify_timer_publication(new,not_before=not_before)
        require(activation.resume_publication_timers_host(raw,sig,**timer_args,
                    timer_permit=tp,fence_check=host_fence)==started,
                "monitored_upgrade_fixture_timer_observed_replay")
        print("U3_REAL_SYSTEMD_SIGNED_TIMER_RESUME_AND_OBSERVED_REPLAY PASS",flush=True)
        # Isolate the subsequent lifecycle fault exercise from timer races.
        # This is disposable fixture cleanup, not a production effect.
        drain_timers()
        def publish(operation):
            original=os.getegid()
            try:
                os.setegid(65532)
                ctl.publish(ctl.DIRECTORY,directory,node,binding,fence)
                runtime.publish(runtime.DIRECTORY,node,pin,binding,fence)
            finally:
                os.setegid(original)
            c=json.loads(Path(ctl.DIRECTORY,ctl.NAME).read_text())
            r=json.loads(Path(runtime.DIRECTORY,runtime.NAME).read_text())
            require(c["manifest_sha256"]==r["manifest_sha256"]==new.manifest_sha256
                    and c["lifecycle"]==operation+"_recorded"
                    and all(x["state"] in (("running",) if operation!="stop" else ("exited","failed"))
                            for x in r["roles"].values()),"monitored_upgrade_fixture_new_publication")
        publish("activation")
        def history(j,record):
            activation._verified_activation_receipt(j,record,raw,sig,old=old,new=new,transition=transition,
                expected=expected,anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
                operator_key=key,operator_pin=operator_pin,review_key=new_review["key"],review_pin=new_review["review_pin"],
                ids=ids,review_report_sha256=report_sha,activation_id=aid)
            return True
        previous=aid
        for operation in ("stop","start"):
            current=dict(ctx,release_sha256=transition["new_release_sha256"],manifest_sha256=new.manifest_sha256,
                transaction_id=secrets.token_hex(16),previous_transaction_id=previous,operation=operation)
            approval=permit(auth.SCHEMA,current)
            actions=[]
            def perform(command):
                actions.append(tuple(command))
                run(command,timeout=55)
            def live(c,p):
                return c==current and p==new and ctl.require_publication_unblocked(fence) and \
                    activation.verify_publisher_pins(new,ids,node_file=node,controller_file=binding,runtime_file=pin)
            with ctl.publication_fence(fence,exclusive=True):
                def execute(gate):
                    return op.execute(directory,*approval,key,operator_pin,current,review=new_review,anchor=anchor,
                        install_permit=install_permit,ids=ids,observe_inventory=inventory,action=perform,
                        observe_boundary=lambda _:healthy(len(driver.STEPS),ids),live_trust=live,activation_check=gate)
                try:
                    execute(None)
                except Hold:
                    pass
                else:
                    require(False,"monitored_upgrade_fixture_missing_history_accepted")
                require(not actions,"monitored_upgrade_fixture_negative_effect")
                final=execute(history)
                require(final["phase"]=="committed" and len(actions)==5 and len(set(actions))==5
                        and execute(history)==final and len(actions)==5,"monitored_upgrade_fixture_post_operation")
            previous=current["transaction_id"]
            publish(operation)
        print("U3_REAL_MONITORED_POST_ACTIVATION_SIGNED_STOP_START_AND_PUBLICATION PASS",flush=True)
    finally:
        os.close(fd)
