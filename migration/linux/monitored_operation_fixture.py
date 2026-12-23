"""Hosted-only root continuation of the actual monitored installation.

Uses the existing root-owned committed journal, actual Docker IDs and original
ephemeral operator key. No production root invocation or custody proof.
"""
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import time

import compose_lifecycle_fixture as base
import compose_plan as plan
import database_identity as db
import deployment_txn as txn
import host_custody
import monitored_manifest as m
import monitored_operation as op
import operation_authorization as auth
import private_lifecycle_adapter as lc
import cloud_controller_publish as ctl
import cloud_runtime_publish as runtime
from offline_pg_identity import observe_clean_cluster

def require(ok,code):
    plan.require(ok,code)

def verify_operations(root,settings,installation,ids,source,env,here):
    require(os.environ.get("GITHUB_ACTIONS")=="true"
            and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
            "monitored_operation_fixture_hosted_only")
    review={k:{"bytes":v.hex()} if isinstance(v,bytes) else str(v) if isinstance(v,Path) else v
            for k,v in settings["review"].items()}
    config=dict(review=review,ctx=settings["install_context"],
        install_permit=[x.hex() for x in settings["install_permit"]],
        key=settings["operator_key"].hex(),ids=ids,source=source,env=env)
    # Inputs only to the isolated root test subprocess; private key is never
    # serialized or logged. The original ephemeral key remains in the fixture.
    result=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/python3","-B",str(here/"monitored_operation_fixture.py"),str(root)],
        input=json.dumps(config).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=780)
    if result.returncode:
        # Preserve only bounded, fixed PASS markers from the root fixture,
        # so a late failure does not hide which actual gates completed.
        import re
        for line in result.stdout.decode(errors="replace").splitlines():
            if re.fullmatch(r"(?:U3|L4)_[A-Z0-9_]+ PASS",line):
                print(line,flush=True)
        stderr=result.stderr.decode(errors="replace")
        # Preserve sanitized diagnostic markers even if the traceback is long.
        for line in stderr.splitlines():
            if line.startswith("U3_SYSTEMD_DIAG ") and len(line)<=512:
                print(line,flush=True)
        print("\n".join(line for line in stderr.splitlines()
              if not line.startswith("U3_SYSTEMD_DIAG "))[-6000:],flush=True)
        require(False,"monitored_operation_fixture_rc_"+str(result.returncode))
    print(result.stdout.decode(),end="",flush=True)

def main(root):
    require(os.geteuid()==0 and os.environ.get("SUDO_UID","").isdigit()
        and root.is_absolute() and root.resolve()==root and root.name.startswith("chezhi-l2-real.")
        and root.stat().st_uid==int(os.environ["SUDO_UID"]) and root.stat().st_mode&0o777==0o700,
        "monitored_operation_fixture_scope")
    raw=sys.stdin.buffer.read(262145)
    require(len(raw)<=262144,"monitored_operation_fixture_input")
    cfg=json.loads(raw)
    review={k:bytes.fromhex(v["bytes"]) if isinstance(v,dict) else v for k,v in cfg["review"].items()}
    review["root"]=Path(review["root"])
    require(review["root"]==root/"monitored-review/bundle","monitored_operation_fixture_bundle_path")
    # Root must not use runner-owned release files as installed artifacts.
    # Verify the signed index, then stage its exact bytes into an isolated
    # root-owned tree. The existing strict release reader is NOT weakened.
    with tempfile.TemporaryDirectory(prefix="chezhi-monitored-root-release-",dir="/tmp") as staging:
        review=stage_root_release(review,Path(staging),int(os.environ["SUDO_UID"]))
        profile=m.verify(**review)
        print("U3_ROOT_RELEASE_SIGNED_BYTES_CUSTODY PASS",flush=True)
        run_operations(root,cfg,review,profile)

def stage_root_release(review,destination,owner):
    import release_trust as trust
    raw=review["release_raw"]
    trust.verify_signature(raw,review["release_signature"],review["publisher_key"],review["publisher_pin"])
    index=m.v.validate_release(raw,review["commit"],review["minimum_sequence"])
    require(destination.is_absolute() and destination.resolve()==destination
            and destination.stat().st_uid==0 and stat.S_IMODE(destination.stat().st_mode)==0o700
            and not list(destination.iterdir()),"monitored_operation_fixture_stage_root")
    for name,digest in index["files"].items():
        source=review["root"]/name
        require(source.resolve()==source,"monitored_operation_fixture_release_path")
        limit=16<<20 if name==m.v.HELPER else 1<<20
        fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as stream:
            before=os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==owner
                    and not before.st_mode&0o022 and 0<before.st_size<=limit,
                    "monitored_operation_fixture_release_source")
            data=stream.read(limit+1)
            after=os.fstat(stream.fileno())
            require(len(data)==before.st_size==after.st_size and
                    before.st_mtime_ns==after.st_mtime_ns and before.st_ctime_ns==after.st_ctime_ns
                    and os.path.samestat(after,source.lstat()) and trust.sha(data)==digest,
                    "monitored_operation_fixture_release_digest")
        target=destination/name
        target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        out=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
        with os.fdopen(out,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        require(trust.sha(trust.read_regular(target,limit))==digest,"monitored_operation_fixture_stage_digest")
    return dict(review,root=destination)

class LostEffect(Exception):
    pass

def run_operations(root,cfg,review,profile):
    ctx=cfg["ctx"]
    anchor=ctx["transaction_id"]
    install_permit=tuple(bytes.fromhex(x) for x in cfg["install_permit"])
    key=bytes.fromhex(cfg["key"])
    ids=cfg["ids"]
    source=cfg["source"]
    env=cfg["env"]
    require(source.startswith("chezhi-l2-real-") and source.endswith("-data")
            and profile.base["pg_volume"]!=source and profile.base["hosts"]==
                {"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},
            "monitored_operation_fixture_source")
    directory=str(root/"monitored-install-controller")
    def run(args,timeout=60):
        p=subprocess.run(base.DOCKER+args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,check=True,timeout=timeout)
        require(len(p.stdout)<=262144,"monitored_operation_fixture_output")
        return p.stdout.decode().strip()
    query=["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT]
    def inventory():
        before=run(query)
        found={}
        for cid in before.splitlines():
            item=json.loads(run(["inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role not in found and ids.get(role)==cid and item["Id"]==cid,"monitored_operation_fixture_id")
            found[role]=item
        network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
        require(plan.volume_users(source,run)==set() and
                plan.volume_users(profile.base["pg_volume"],run)=={ids["postgres"]}
                and run(query)==before,"monitored_operation_fixture_volume")
        return found,network
    def snapshot():
        return m.verify_inventory(profile,*inventory(),allow_partial=True)
    def sql():
        return run(["exec",ids["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi",
                    "-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],10)
    system_id=db.verify(sql(),ctx["database_sha256"])["system_identifier"]
    def boundary(step):
        s=snapshot()["states"]
        require(m.v.verify_private_inputs(profile.base,running=s["private-unix"]=="running"),"monitored_operation_fixture_inputs")
        if s["postgres"]=="exited":
            def command(args,*,timeout,allow_failure):
                try:
                    return run(args,timeout)
                except subprocess.SubprocessError:
                    if allow_failure:return None
                    raise
            require(all(x=="exited" for x in s.values()),"monitored_operation_fixture_writers")
            return observe_clean_cluster(profile.base["pg_volume"],profile.images["postgres"],
                lambda:{k:v for k,v in snapshot()["states"].items() if k!="private-unix"},command,
                deployment_id=profile.base["deployment_id"])==system_id
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            try:
                require(db.verify(sql(),ctx["database_sha256"])["system_identifier"]==system_id,"monitored_operation_fixture_db")
                if s["origin"]=="running":
                    run(["exec",ids["origin"],"/chezhi-server","health-probe"],5)
                if s["private-unix"]=="running":
                    from host_probe_fixture import relay_exchange
                    class Probe:pass
                    f=Probe()
                    f.env=env
                    status,_,body=relay_exchange(f,str(root/"probe-admin-ca"),profile.base["hosts"]["admin"],"/login",
                        container=ids["admin-gateway"],identity=(str(root/"private-client-fixture/fixture-other.pem"),
                                                               str(root/"private-client-fixture/fixture-other.key")))
                    require(status==200 and 'name="login_csrf"' in body,"monitored_operation_fixture_mtls")
                return True
            except subprocess.SubprocessError:
                time.sleep(.25)
        return False
    work=root/"monitored-install-keys"
    def sign(data):
        raw=json.dumps(data,separators=(",",":")).encode()
        path=work/"operation.raw"
        path.write_bytes(raw)
        sig=subprocess.run(["/usr/bin/openssl","pkeyutl","-sign","-inkey",str(work/"operator.key"),"-rawin","-in",str(path)],
            check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10).stdout
        return raw,sig
    previous=anchor
    for operation in ("stop","start"):
        expected=dict(ctx,transaction_id=secrets.token_hex(16),previous_transaction_id=previous,operation=operation)
        now=int(time.time())
        permit=dict(expected,schema=auth.SCHEMA,issued_at=now-1,expires_at=now+599)
        raw,sig=sign(permit)
        actions=[]
        interrupt_at=ids["origin"] if operation=="stop" else ids["postgres"]
        interrupted=False
        def action(args):
            nonlocal interrupted
            actions.append(tuple(args))
            run(args,55)
            if not interrupted and args[-1]==interrupt_at:
                interrupted=True
                raise LostEffect()
        def live(c,p):
            return c==expected and p==profile and host_custody.observe_host(run)["host_sha256"]==ctx["host_sha256"]
        def execute(raw,sig,**kwargs):
            return op.execute(directory,raw,sig,key,review["operator_pin"],expected,review=review,
                anchor=anchor,install_permit=kwargs.get("proof",install_permit),ids=ids,
                observe_inventory=inventory,action=action,observe_boundary=boundary,live_trust=live,
                resume=kwargs.get("resume",False))
        before=txn.status(directory)
        old_raw,old_sig=sign(dict(permit,manifest_sha256=m.trust.sha(json.dumps(profile.base).encode())))
        for bad_raw,bad_sig,proof in ((raw,bytes([sig[0]^1])+sig[1:],install_permit),
                                      (old_raw,old_sig,install_permit),
                                      (raw,sig,(install_permit[0],b"\0"*64))):
            try:
                execute(bad_raw,bad_sig,proof=proof)
            except plan.Hold:
                pass
            else:
                require(False,"monitored_operation_fixture_negative")
            require(not actions and txn.status(directory)==before,"monitored_operation_fixture_negative_effect")
        try:
            execute(raw,sig)
        except LostEffect:
            pass
        else:
            require(False,"monitored_operation_fixture_missing_interrupt")
        with txn.locked(directory) as journal:
            pending=journal.read()
            expected_step="stop_origin" if operation=="stop" else "start_database"
            require(pending["phase"]=="pending" and txn.PLANS[operation][len(pending["receipts"])]==expected_step,
                    "monitored_operation_fixture_pending_step")
        saved=list(actions)
        try:
            execute(raw,sig)
        except plan.Hold as exc:
            require(str(exc)=="operation_authorization_resume_required","monitored_operation_fixture_resume_hold")
        else:
            require(False,"monitored_operation_fixture_unapproved_resume")
        require(actions==saved,"monitored_operation_fixture_unapproved_effect")
        final=execute(raw,sig,resume=True)
        require(final["phase"]=="committed" and len(actions)==5 and len(set(actions))==5,
                "monitored_operation_fixture_effect_count")
        saved=list(actions)
        require(execute(raw,sig)==final and actions==saved,"monitored_operation_fixture_replay")
        previous=expected["transaction_id"]
        # Real root publisher observes the SAME journal without a second chown.
        node=root/"monitored-publication/node"
        binding=root/"monitored-publication/cloud-controller-binding.json"
        pin=root/"monitored-publication/cloud-runtime-binding.json"
        fence=root/"monitored-publication/cloud-publication.lock"
        # Reuse the exact lock provisioned by the installation fixture;
        # never fall back to the production path or recreate the inode.
        with ctl.publication_fence(fence,exclusive=True) as locked:
            require(locked() is True,"monitored_operation_fixture_publication_fence")
        # Publisher checks effective GID. Keep root UID and switch only the
        # process's effective group temporarily; journal remains root-owned.
        original=os.getegid()
        try:
            os.setegid(65532)
            ctl.publish(ctl.DIRECTORY,directory,node,binding,fence)
            runtime.publish(runtime.DIRECTORY,node,pin,binding,fence)
        finally:
            os.setegid(original)
        status=json.loads(Path(ctl.DIRECTORY,ctl.NAME).read_text())
        state=json.loads(Path(runtime.DIRECTORY,runtime.NAME).read_text())
        require(status["lifecycle"]==operation+"_recorded" and
            all(x["state"]== "running" if operation=="start" else x["state"] in ("exited","failed")
                for x in state["roles"].values()),"monitored_operation_fixture_publication")
        print("U3_REAL_MONITORED_SIGNED_"+operation.upper()+"_SAME_IDS_NO_REPLAY_AND_PUBLICATION PASS",flush=True)
        print("U3_REAL_MONITORED_SIGNED_"+operation.upper()+"_LOST_EFFECT_EXPLICIT_RESUME PASS",flush=True)
    from monitored_upgrade_fixture import verify_upgrade
    from monitored_systemd_fixture import hosted_systemd
    with hosted_systemd(root,review,profile,Path(directory),root/"monitored-publication") as host:
        verify_upgrade(root,cfg,review,profile,previous,system_id,run,host=host)

if __name__=="__main__":
    require(len(sys.argv)==2,"monitored_operation_fixture_args")
    main(Path(sys.argv[1]))
