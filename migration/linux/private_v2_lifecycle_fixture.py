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
import stat
import subprocess
import sys
import time

import compose_lifecycle_fixture as base
import private_deployment_contract as contract
import private_runtime_adoption as adoption
import compose_plan as plan
from compose_plan import require, Hold
from private_host_binding import HELPER_PATH
from host_probe_fixture import relay_exchange
from private_unix_fixture import root_command, PEER_UID, PEER_GID, SOCKET_DIR

def main(root,*,monitored=False,release_storage=None):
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
    identity=hashlib.sha256((project+("-monitored-cold-clone" if monitored else "-v2-cold-clone")).encode()).hexdigest()[:32]
    volume=f"{plan.PROJECT}-{identity}-pg18"
    label="label=com.docker.compose.project="+plan.PROJECT
    require(run(["ps","-aq","--filter",label])=="" and
            run(["network","ls","-q","--filter","name=^"+plan.PROJECT+"_private$"])==""
            and run(["volume","ls","-q","--filter","name=^"+volume+"$"])==""
            and not os.path.lexists(SOCKET_DIR) and not os.path.lexists(HELPER_PATH.parent),
            "private_v2_existing_resources")
    actual = {role:os.environ[key] for role,key in {
        "postgres":"CHEZHI_PG_IMAGE","origin":"CHEZHI_ORIGIN_IMAGE",
        "license_gateway":"CHEZHI_LICENSE_GATEWAY_IMAGE","admin_gateway":"CHEZHI_ADMIN_GATEWAY_IMAGE"}.items()}
    actual["private_unix"]="chezhi-l2-private-unix:ci"
    image_ids={role.replace("_","-"):run(["image","inspect","--format","{{.Id}}",ref])
               for role,ref in actual.items()}
    require(all(re.fullmatch(r"sha256:[0-9a-f]{64}",x) for x in image_ids.values()),
            "private_v2_image_ids")
    admin=root/("monitored-admin" if monitored else "v2-admin")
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
    made_volume=made_socket=compose_started=made_helper_dir=False
    monitoring_dirs=[]
    settings=None
    require(release_storage is None or monitored and release_storage in ("readonly","drafts"),
            "monitored_release_fixture_mode")
    release_dirs=[]
    if release_storage:
        from monitored_release_storage_fixture import fixed_directories, release_files
        require(not os.path.lexists(fixed_directories(release_storage)[0][0]),"monitored_release_fixture_existing_root")
    if monitored:
        import cloud_monitoring_contract as monitoring
        require(not any(os.path.lexists(p) for p in monitoring.DIRECTORIES),"monitored_fixture_existing_paths")
        settings=dict(here=here,env=env,actual={r.replace("_","-"):tag for r,tag in actual.items()},
                      release_storage=release_storage)
    def snapshot(*, allow_partial=False, allow_upgrade_created=False, selected_manifest=None, selected_images=None):
        ids=run(["ps","-aq","--no-trunc","--filter",label]).splitlines()
        containers={}
        for cid in ids:
            item=json.loads(run(["inspect","--format","{{json .}}",cid]))
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role not in containers, "private_v2_duplicate_role")
            containers[role]=item
        network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
        result=adoption.verify_inventory(selected_manifest or manifest,selected_images or image_ids,containers,network,
            allow_partial=allow_partial,allow_upgrade_created=allow_upgrade_created)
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
    def helper_gate(expected, reason=None):
        # Only a controlled error code from the verifier may enter CI logs.
        # No arbitrary exception text, stderr, key material or host paths.
        program = """
import sys
from compose_plan import Hold
import private_host_binding as b
try:
    b.verify_helper_digest(sys.argv[1])
except Hold as exc:
    code=str(exc)
    if code.isascii() and code.replace("_","").isalnum() and len(code)<=96:
        print(code)
    else:
        print("private_helper_unspecified_hold")
    sys.exit(1)
except (OSError, ValueError, TypeError):
    print("private_helper_io_or_contract")
    sys.exit(1)
print("private_helper_digest_verified")
"""
        result=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/env","PYTHONDONTWRITEBYTECODE=1",
            "PYTHONPATH="+str(here),"/usr/bin/python3","-c",program,expected],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        code=result.stdout.decode("ascii",errors="replace").strip()
        safe=code if re.fullmatch(r"[a-z0-9_]{1,96}",code) else "no_controlled_code"
        require(result.returncode==(0 if reason is None else 1)
                and code==(reason or "private_helper_digest_verified"),
                "private_v2_helper_gate_rc_"+str(result.returncode)+"_"+safe)
    def request(ids, *, via_helper=False):
        # Reuse real mTLS probe with the new exact admin container ID.
        class Probe:
            pass
        f=Probe()
        f.env=env
        argv=None
        if via_helper:
            argv=["/usr/bin/sudo","-n","/usr/bin/setpriv","--reuid",str(PEER_UID),"--regid",str(PEER_GID),
                  "--clear-groups","--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all",
                  "/usr/bin/env","-i","SSH_ORIGINAL_COMMAND=chezhi-admin-connect-v1",str(HELPER_PATH),"connect"]
        status,_,body=relay_exchange(f,str(root/"probe-admin-ca"),manifest["hosts"]["admin"],"/login",
            container=ids["admin-gateway"],identity=(str(root/"private-client-fixture/fixture-other.pem"),
                                                     str(root/"private-client-fixture/fixture-other.key")),
            fixture_command=argv)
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
        if monitored:
            for directory,owner in zip(monitoring.DIRECTORIES,(65530,0,0)):
                root_command("/usr/bin/mkdir","-m","0750",directory)
                monitoring_dirs.append(directory)
                root_command("/usr/bin/chown",f"{owner}:65532",directory)
        if release_storage:
            for directory,owner,mode in fixed_directories(release_storage):
                root_command("/usr/bin/mkdir","-m",mode,directory)
                release_dirs.append(directory)
                root_command("/usr/bin/chown",owner,directory)
            input_fixture=root/"release-input-fixture"
            input_fixture.write_bytes(b"synthetic malformed envelope\n")
            envelope=release_files()[0]
            root_command("/usr/bin/install","-m","0600","-o","65532","-g","65532",input_fixture,envelope)
        compose_started=True
        from private_v2_install_fixture import verify_install
        installation=verify_install(root,manifest,image_ids,run,compose,check_inputs,request,source,monitored=settings)
        if monitored:
            import monitored_manifest as monitored_contract
            from monitored_install_fixture import verify_owner_page
            containers={}
            for cid in run(["ps","-aq","--no-trunc","--filter",label]).splitlines():
                item=json.loads(run(["container","inspect","--format","{{json .}}",cid]))
                containers[item["Config"]["Labels"]["com.docker.compose.service"]]=item
            network=json.loads(run(["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"]))
            first=monitored_contract.verify_inventory(settings["profile"],containers,network)
            require(first["lifecycle"]=="running","monitored_fixture_running")
            try:
                adoption.verify_inventory(manifest,image_ids,containers,network)
            except Hold:
                pass
            else:
                require(False,"monitored_fixture_legacy_gate")
            verify_owner_page(root,settings["profile"],installation[0],first["container_ids"],env,run,here)
            if release_storage:
                from monitored_release_storage_fixture import verify_release_mount_flags, verify_workspace
                verify_release_mount_flags(first["container_ids"]["origin"],release_storage,run,
                    lambda pid: root_command("/usr/bin/cat",Path("/proc")/pid/"mountinfo"))
                verify_workspace(root,settings["profile"],first["container_ids"],env,create=True)
                print("U3_REAL_RELEASE_"+release_storage.upper()+"_SIGNED_INSTALL_FIXED_MOUNTS PASS",flush=True)
            from monitored_operation_fixture import verify_operations
            verify_operations(root,settings,installation,first["container_ids"],source,env,here)
            return
        first=snapshot()
        require(first["lifecycle"]=="running","private_v2_first_running")
        ids=first["container_ids"]
        ready(ids)
        request(ids)
        print("L4_V2_REAL_FIVE_ROLE_COMPOSE_RUNNING PASS",flush=True)
        import cloud_runtime_publish as runtime_status
        pin=dict(deployment_id=identity,manifest_sha256="e"*64,ids=ids,images=image_ids)
        def observe_command(args):
            try:
                return run(args,timeout=10)
            except subprocess.CalledProcessError as exc:
                # Do not echo the Docker response or container configuration.
                # A controlled diagnostic distinguishes format failure from
                # an otherwise valid but changed inventory.
                print("U2_RUNTIME_QUERY_FAILED rc="+str(exc.returncode),flush=True)
                return None
        def observed():
            return runtime_status.observe(pin,observe_command)
        deadline=time.monotonic()+20
        while True:
            running=observed()
            if all(x["state"]=="running" for x in running.values()) and running["postgres"]["health"]=="healthy":
                break
            require(time.monotonic()<deadline,"u2_real_runtime_running")
            time.sleep(.25)
        require(all(x["state"]=="running" for x in running.values())
                and running["postgres"]["health"]=="healthy"
                and running["private-unix"]["health"]=="not_configured","u2_real_runtime_running")
        wrong=dict(pin,images=dict(image_ids,origin="sha256:"+"f"*64))
        require(all(x["state"]=="unknown" for x in runtime_status.observe(wrong,observe_command).values()),
                "u2_wrong_image_observation")
        print("U2_REAL_FIVE_PINNED_CONTAINER_STATES_AND_WRONG_IMAGE_DENIAL PASS",flush=True)
        # Stop the broker first; the same socket must disappear naturally.
        for role in reversed(adoption.ROLES):
            run(["stop",ids[role]],timeout=45)
        stopped=snapshot()
        require(stopped["lifecycle"]=="exited" and stopped["container_ids"]==ids,"private_v2_stopped_identity")
        check_inputs(False)
        require(run(["inspect","--format","{{.State.ExitCode}}",ids["private-unix"]])=="0",
                "private_v2_broker_graceful_exit")
        print("L4_V2_REAL_ORDERED_STOP_SOCKET_CLEANUP PASS",flush=True)
        # Docker may report a nonzero process exit even for an explicitly
        # stopped image without a graceful SIGTERM handler. Preserve the
        # actual exit classification; the deployment journal is separate.
        expected_stopped={r:dict(state="exited" if run(["inspect","--format","{{.State.ExitCode}}",cid])=="0"
                                        else "failed",health="not_running") for r,cid in ids.items()}
        require(observed()==expected_stopped,"u2_real_runtime_stopped")
        print("U2_REAL_FIVE_STOPPED_CONTAINER_STATES PASS",flush=True)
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
        # Extract from the exact already-reviewed read-only container.
        # No claimed registry/publisher provenance for this synthetic digest.
        extracted=root/"v2-private-helper"
        run(["cp",ids["private-unix"]+":/chezhi-private-unix",str(extracted)])
        expected=hashlib.sha256(extracted.read_bytes()).hexdigest()
        root_command("/usr/bin/mkdir","-m","0755",HELPER_PATH.parent)
        made_helper_dir=True
        root_command("/usr/bin/install","-o","0","-g","0","-m","0555",extracted,HELPER_PATH)
        helper_gate(expected)
        helper_gate("f"*64,"private_helper_digest_mismatch")
        # Real permission changes in the isolated test directory must fail
        # for the expected reason, not merely because execution failed.
        root_command("/usr/bin/chmod","0775",HELPER_PATH)
        try:
            helper_gate(expected,"private_helper_file_boundary")
        finally:
            root_command("/usr/bin/chmod","0555",HELPER_PATH)
        root_command("/usr/bin/chmod","0775",HELPER_PATH.parent)
        try:
            helper_gate(expected,"private_helper_ancestor_boundary_0")
        finally:
            root_command("/usr/bin/chmod","0755",HELPER_PATH.parent)
        helper_gate(expected)
        request(ids,via_helper=True)
        print("L4_V2_REAL_HOST_HELPER_DIGEST_AND_MTLS PASS",flush=True)
        # Simulate abnormal broker termination, not a host or PG crash.
        # No production recovery policy may automatically unlink a node.
        sock=SOCKET_DIR/"relay.sock"
        def socket_metadata():
            # The CI runner is intentionally not a member of the relay group.
            # Read only fixed inode metadata through the existing privileged
            # fixture helper; never chmod/chown the protected socket directory.
            raw=root_command("/usr/bin/stat","--format=%d %i %u %g %f","--",sock).decode().strip()
            fields=raw.split()
            require(len(fields)==5 and all(x.isdecimal() for x in fields[:4])
                    and re.fullmatch(r"[0-9a-f]+",fields[4]),"private_v2_socket_metadata")
            return tuple(map(int,fields[:4]))+(int(fields[4],16),)
        old_sock=socket_metadata()
        require(stat.S_ISSOCK(old_sock[4]),"private_v2_crash_socket")
        broker=ids["private-unix"]
        run(["kill","--signal","KILL",broker])
        require(run(["wait",broker])=="137","private_v2_crash_exit")
        broken=observed()
        require(broken["private-unix"]==dict(state="failed",health="not_running")
                and all(broken[r]["state"]=="running" for r in adoption.ROLES if r!="private-unix"),
                "u2_real_runtime_failed")
        print("U2_REAL_CRASHED_BROKER_DISTINCT_FROM_RUNNING PASS",flush=True)
        # Exercise the real publisher on the isolated live stack. No
        # production configuration or global /run path is created.
        runtime_dir=root/"u2-runtime-status"
        root_command("/usr/bin/install","-d","-o","0","-g","65532","-m","0750",runtime_dir)
        for name,data,mode in (
            ("u2-runtime-node-source","b"*32+"\n","0444"),
            ("u2-publication-fence-source","","0400"),
            ("u2-runtime-pin-source",json.dumps(pin),"0400"),
            ("u2-runtime-binding-source",json.dumps({k:pin[k] for k in ("deployment_id","manifest_sha256")}),"0400"),
        ):
            (root/name).write_text(data)
            root_command("/usr/bin/install","-o","0","-g","0","-m",mode,root/name,root/(name+"-root"))
        root_command("/usr/bin/setpriv","--reuid=0","--regid=65532","--clear-groups","--no-new-privs",
            "/usr/bin/python3","-B","-c",
            "import sys; sys.path.insert(0,sys.argv[1]); import cloud_runtime_publish as p; p.publish(*sys.argv[2:])",
            here,runtime_dir,root/"u2-runtime-node-source-root",root/"u2-runtime-pin-source-root",root/"u2-runtime-binding-source-root",root/"u2-publication-fence-source-root")
        published=json.loads(root_command("/usr/bin/cat",runtime_dir/"runtime-status.json"))
        require(published["roles"]==broken and published["schema"]==runtime_status.SCHEMA
                and published["node_id"]=="b"*32 and published["deployment_id"]==identity
                and published["manifest_sha256"]=="e"*64,"u2_real_runtime_published")
        require(root_command("/usr/bin/stat","-c","%u:%g:%a",runtime_dir/"runtime-status.json").decode().strip()=="0:65532:640",
                "u2_real_runtime_publish_permissions")
        print("U2_REAL_RUNTIME_ATOMIC_PUBLICATION PASS",flush=True)
        try:
            snapshot()
        except Hold as exc:
            require(str(exc)=="private_adoption_lifecycle","private_v2_unexpected_partial_hold")
        else:
            require(False,"private_v2_partial_stack_accepted")
        require(old_sock==socket_metadata(),"private_v2_crash_node_changed")
        run(["start",broker])
        require(run(["wait",broker],timeout=10)=="1","private_v2_stale_socket_not_denied")
        require(old_sock==socket_metadata(),"private_v2_stale_node_replaced")
        # Only the hosted fixture owns this node. Exact stopped ID,
        # original inode and absence of any listener are prerequisites for
        # this explicit test-only repair; never exported as controller logic.
        require(run(["inspect","--format","{{.State.Status}}",broker])=="exited"
                and run(["inspect","--format","{{.Image}}",broker])==image_ids["private-unix"],
                "private_v2_repair_container")
        require(old_sock==socket_metadata() and old_sock[2]==65535
                and old_sock[3]==PEER_GID and stat.S_IMODE(old_sock[4])==0o660,
                "private_v2_repair_node")
        probe=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/python3","-c",
            "import socket,sys,errno; s=socket.socket(socket.AF_UNIX); s.settimeout(2); "
            "rc=s.connect_ex(sys.argv[1]); sys.exit(0 if rc==errno.ECONNREFUSED else 1)",str(sock)],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
        require(probe.returncode==0,"private_v2_stale_listener_not_proven")
        root_command("/usr/bin/rm","--",sock)
        run(["start",broker])
        ready(ids)
        require(snapshot()==first,"private_v2_repair_structure")
        request(ids,via_helper=True)
        print("L4_V2_REAL_BROKER_CRASH_STALE_DENIAL_EXPLICIT_FIXTURE_REPAIR PASS",flush=True)
        from private_v2_transaction_fixture import verify_transaction
        verify_transaction(root, manifest, ids, image_ids, run,
            lambda: snapshot(allow_partial=True), check_inputs,
            lambda: request(ids,via_helper=True), lambda: helper_gate(expected),installation=installation)
        require(snapshot()==first,"private_v2_journal_final_inventory")
        from private_v2_ssh_fixture import verify_ssh_policy_fixture
        verify_ssh_policy_fixture(root, manifest, expected, env)
        from private_v2_upgrade_fixture import verify_upgrade
        verify_upgrade(root,manifest,ids,image_ids,run,snapshot,compose,env,check_inputs,
                       lambda current: request(current,via_helper=True))
    finally:
        if made_helper_dir:
            root_command("/usr/bin/rm","-f","--",HELPER_PATH)
            root_command("/usr/bin/rmdir",HELPER_PATH.parent)
        if compose_started:
            run(compose+["down"],timeout=90)
        if release_dirs:
            for path in release_files():
                if path.parent in release_dirs:
                    root_command("/usr/bin/rm","-f","--",path)
            for directory in reversed(release_dirs):
                root_command("/usr/bin/rmdir",directory)
        for directory in reversed(monitoring_dirs):
            # Only files owned by this disposable hosted fixture.
            for name in ("host-resources.json","controller-status.json","runtime-status.json"):
                root_command("/usr/bin/rm","-f","--",Path(directory)/name)
            root_command("/usr/bin/rmdir",directory)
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
    args=sys.argv[2:]
    require(len(sys.argv)>=2 and args in ([],["--monitored"],["--monitored","readonly"],
                                         ["--monitored","drafts"]),"private_v2_fixture_args")
    main(Path(sys.argv[1]),monitored=bool(args),release_storage=args[1] if len(args)==2 else None)
