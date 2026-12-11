"""Hosted-only five-role V2 Compose lifecycle rehearsal with a synthetic cold clone.

Only invoked after the original disposable project is down. No production
manifest, signature, database import, external ingress or installed SSH account.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time

import compose_lifecycle_fixture as base
import private_deployment_contract as contract
import private_runtime_adoption as adoption
import compose_plan as plan
from compose_plan import require
from host_probe_fixture import relay_exchange
from private_unix_fixture import root_command, PEER_UID, PEER_GID, SOCKET_DIR

def main(root):
    project = base.fixture_scope(root, os.environ)
    source = os.environ["CHEZHI_PG_VOLUME"]
    env = {"PATH":"/usr/local/bin:/usr/bin:/bin", "LC_ALL":"C"}
    def run(args, *, timeout=60):
        result = subprocess.run(base.DOCKER+args, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=timeout)
        require(len(result.stdout)<=262144, "private_v2_fixture_output")
        return result.stdout.decode().strip()
    require(plan.volume_users(source,run)==set(), "private_v2_source_not_stopped")
    old = json.loads(run(["volume","inspect","--format","{{json .}}",source]))
    require(old["Name"]==source and old["Driver"]=="local" and old["Scope"]=="local"
            and not old.get("Options") and old["Labels"]["com.chezhi.fixture-project"]==project,
            "private_v2_source_volume")
    identity=hashlib.sha256((project+"-v2-cold-clone").encode()).hexdigest()[:32]
    volume=f"{plan.PROJECT}-{identity}-pg18"
    label="label=com.docker.compose.project="+plan.PROJECT
    require(run(["ps","-aq","--filter",label])=="" and
            run(["network","ls","-q","--filter","name=^"+plan.PROJECT+"_private$"])==""
            and run(["volume","ls","-q","--filter","name=^"+volume+"$"])==""
            and not os.path.lexists(SOCKET_DIR), "private_v2_existing_resources")
    actual = {role:os.environ[key] for role,key in {
        "postgres":"CHEZHI_PG_IMAGE","origin":"CHEZHI_ORIGIN_IMAGE",
        "license_gateway":"CHEZHI_LICENSE_GATEWAY_IMAGE","admin_gateway":"CHEZHI_ADMIN_GATEWAY_IMAGE"}.items()}
    actual["private_unix"]="chezhi-l2-private-unix:ci"
    image_ids={role.replace("_","-"):run(["image","inspect","--format","{{.Id}}",ref])
               for role,ref in actual.items()}
    require(all(re.fullmatch(r"sha256:[0-9a-f]{64}",x) for x in image_ids.values()),
            "private_v2_image_ids")
    admin=root/"v2-admin"
    admin.mkdir(mode=0o700)
    for name in ("origin-ca","tls-cert","tls-key"):
        root_command("/usr/bin/install","-m","0600","-o","65534","-g","65534",root/"admin"/name,admin/name)
    policy=root/"private-policy-replacement"
    for name in ("client-ca","client-pin"):
        root_command("/usr/bin/install","-m","0600","-o","65534","-g","65534",policy/name,admin/name)
    root_command("/usr/bin/chown","65534:65534",admin)
    def digest(path):
        return hashlib.sha256(root_command("/usr/bin/cat",path)).hexdigest()
    # Locally built CI tags have no registry RepoDigest. A synthetic manifest
    # binds their actual content IDs for structural testing ONLY.
    manifest=dict(schema=contract.SCHEMA,project=plan.PROJECT,deployment_id=identity,pg_volume=volume,
        images={role:"fixture-"+role.replace("_","-")+"@"+image_ids[role.replace("_","-")]
                for role in contract.SERVICES},
        hosts={"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},
        inputs={"origin":str(root/"runtime"),"license_gateway":str(root/"gateway"),"admin_gateway":str(admin)},
        private_admin=dict(mode="mtls-unix-ssh",peer_uid=PEER_UID,peer_gid=PEER_GID,
                           client_ca_sha256=digest(admin/"client-ca"),client_pin_sha256=digest(admin/"client-pin")))
    env.update(contract.compose_environment(manifest))
    for role,key in {"postgres":"CHEZHI_PG_IMAGE","origin":"CHEZHI_ORIGIN_IMAGE",
        "license_gateway":"CHEZHI_LICENSE_GATEWAY_IMAGE","admin_gateway":"CHEZHI_ADMIN_GATEWAY_IMAGE",
        "private_unix":"CHEZHI_PRIVATE_UNIX_IMAGE"}.items():
        env[key]=actual[role]
    here=Path(__file__).resolve().parent
    compose=["compose","-p",plan.PROJECT,"--env-file","/dev/null",
             "-f",str(here/"compose.runtime-candidate.yml"),"-f",str(here/"compose.private-admin-candidate.yml"),
             "--profile","runtime","--profile","admin"]
    made_volume=made_socket=compose_started=False
    def snapshot():
        ids=run(["ps","-aq","--no-trunc","--filter",label]).splitlines()
        containers={}
        for cid in ids:
            item=json.loads(run(["inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role not in containers, "private_v2_duplicate_role")
            containers[role]=item
        network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
        result=adoption.verify_inventory(manifest,image_ids,containers,network)
        require(plan.volume_users(volume,run)=={result["container_ids"]["postgres"]},
                "private_v2_foreign_volume_user")
        require(plan.volume_users(source,run)==set(),"private_v2_source_reopened")
        return result
    def check_inputs(running):
        # Only protected synthetic fixture inputs; the privileged read-only
        # checker receives no keys on argv and prints no file contents.
        result=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/env","PYTHONDONTWRITEBYTECODE=1",
            "PYTHONPATH="+str(here),"/usr/bin/python3","-c",
            "import json,sys,private_deployment_contract as v; assert v.verify_private_inputs(json.load(sys.stdin),running="+str(running)+")"],
            input=json.dumps(manifest).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        require(result.returncode==0,"private_v2_protected_inputs_rc_"+str(result.returncode))
    def ready(ids):
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            try:
                run(["exec",ids["origin"],"/chezhi-server","health-probe"],timeout=5)
                check_inputs(True)
                return
            except (ValueError,OSError,subprocess.SubprocessError):
                time.sleep(.25)
        require(False,"private_v2_readiness")
    def request(ids):
        # Reuse real mTLS probe with the new exact admin container ID.
        class Probe:
            pass
        f=Probe()
        f.env=env
        status,_,body=relay_exchange(f,str(root/"probe-admin-ca"),manifest["hosts"]["admin"],"/login",
            container=ids["admin-gateway"],identity=(str(root/"private-client-fixture/fixture-other.pem"),
                                                     str(root/"private-client-fixture/fixture-other.key")))
        require(status==200 and 'name="login_csrf"' in body,"private_v2_mtls_login")
    try:
        run(["volume","create","--label","com.chezhi.deployment-id="+identity,
             "--label","com.chezhi.volume-role=postgres18",volume])
        made_volume=True
        require(plan.volume_confirmed(manifest,run),"private_v2_clone_labels")
        run(["run","--rm","--pull","never","--network","none","--user","0:0",
             "--mount",f"type=volume,src={source},dst=/source,readonly",
             "--mount",f"type=volume,src={volume},dst=/var/lib/postgresql",
             "--entrypoint","/bin/sh",actual["postgres"],"-ec",
             'test "$(cat /source/18/docker/PG_VERSION)" = 18; test ! -e /source/18/docker/postmaster.pid; test -z "$(ls -A /var/lib/postgresql)"; cp -a /source/. /var/lib/postgresql/'],
            timeout=60)
        require(plan.volume_users(source,run)==set(),"private_v2_source_after_copy")
        root_command("/usr/bin/mkdir","-m","0750",SOCKET_DIR)
        made_socket=True
        root_command("/usr/bin/chown",f"65535:{PEER_GID}",SOCKET_DIR)
        check_inputs(False)
        compose_started=True
        run(compose+["up","-d","--pull","never"],timeout=90)
        first=snapshot()
        require(first["lifecycle"]=="running","private_v2_first_running")
        ids=first["container_ids"]
        ready(ids)
        request(ids)
        print("L4_V2_REAL_FIVE_ROLE_COMPOSE_RUNNING PASS",flush=True)
        # Stop the broker first; the same socket must disappear naturally.
        for role in reversed(adoption.ROLES):
            run(["stop",ids[role]],timeout=45)
        stopped=snapshot()
        require(stopped["lifecycle"]=="exited" and stopped["container_ids"]==ids,"private_v2_stopped_identity")
        check_inputs(False)
        require(run(["inspect","--format","{{.State.ExitCode}}",ids["private-unix"]])=="0",
                "private_v2_broker_graceful_exit")
        print("L4_V2_REAL_ORDERED_STOP_SOCKET_CLEANUP PASS",flush=True)
        # Reuse exact container IDs, wait for database and origin readiness.
        for role in adoption.ROLES:
            run(["start",ids[role]])
            if role=="postgres":
                deadline=time.monotonic()+30
                while run(["inspect","--format","{{.State.Health.Status}}",ids[role]])!="healthy":
                    require(time.monotonic()<deadline,"private_v2_restart_database")
                    time.sleep(.25)
            if role=="origin":
                deadline=time.monotonic()+25
                while True:
                    try:
                        run(["exec",ids[role],"/chezhi-server","health-probe"],timeout=5)
                        break
                    except subprocess.SubprocessError:
                        require(time.monotonic()<deadline,"private_v2_restart_origin")
                        time.sleep(.25)
        ready(ids)
        require(snapshot()==first,"private_v2_restart_structure")
        request(ids)
        print("L4_V2_REAL_SAME_ID_RESTART_AND_MTLS PASS",flush=True)
    finally:
        if compose_started:
            run(compose+["down"],timeout=90)
        if made_socket:
            # Never auto-delete a stale socket here. A residual node fails
            # the test instead of being silently treated as clean.
            root_command("/usr/bin/rmdir",SOCKET_DIR)
        if made_volume:
            require(plan.volume_users(volume,run)==set(),"private_v2_clone_still_referenced")
            run(["volume","rm",volume])
        require(plan.volume_users(source,run)==set() and run(["ps","-aq","--filter",label])=="",
                "private_v2_final_inventory")

if __name__=="__main__":
    require(len(sys.argv)==2,"private_v2_fixture_args")
    main(Path(sys.argv[1]))
