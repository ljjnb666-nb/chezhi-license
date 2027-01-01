"""Hosted-only monitored profile and actual owner HTTP check.

Locally built image tags and ephemeral signer keys are synthetic provenance.
Do not run on a real deployment host. No release or custody claim.
"""
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from http.cookies import SimpleCookie

import monitored_manifest as m
import private_deployment_contract as v
import cloud_monitoring_contract as monitoring
import release_trust as trust
from compose_plan import require
from private_unix_fixture import root_command
from private_admin_fixture import token
from host_probe_fixture import relay_exchange

def prepare_review(root,manifest,images,run,compose,host,operator_pin,settings):
    work=root/"monitored-review"
    work.mkdir(mode=0o700)
    bundle=work/"bundle"
    bundle.mkdir()
    source=settings["here"].parent.parent
    for name in v.FILES:
        dest=bundle/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        if name==v.HELPER:
            # Not an installed helper or actual host custody proof.
            dest.write_bytes(b"synthetic monitored fixture helper")
        else:
            shutil.copyfile(source/name,dest)
    def ssl(*args):
        return subprocess.run(["/usr/bin/openssl",*map(str,args)],check=True,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10).stdout
    keys={}
    for role in ("review","publisher","custody"):
        key=work/(role+".key")
        ssl("genpkey","-algorithm","ED25519","-out",key)
        keys[role]=ssl("pkey","-in",key,"-pubout","-outform","DER")
    def sign(data,role):
        raw=json.dumps(data,separators=(",",":")).encode()
        path=work/(role+".raw")
        path.write_bytes(raw)
        return raw,ssl("pkeyutl","-sign","-inkey",work/(role+".key"),"-rawin","-in",path)
    commit="a"*40
    release_images={r:dict(reference=manifest["images"][r],image_id=images[r.replace("_","-")])
                    for r in v.SERVICES}
    for role in ("paired_backup","paired_rehearsal"):
        image=run(["image","inspect","--format","{{.Id}}","chezhi-l2-"+role.replace("_","-")+":ci"])
        release_images[role]=dict(reference="fixture-"+role.replace("_","-")+"@"+image,image_id=image)
    release,release_sig=sign(dict(schema=v.RELEASE,source_commit=commit,sequence=1,platform="linux/amd64",
        images=release_images,files={n:trust.sha((bundle/n).read_bytes()) for n in v.FILES}),"publisher")
    node=secrets.token_hex(16)
    profile_data=dict(schema=m.SCHEMA,scope=m.SCOPE,base_manifest=manifest,node_id=node,
                      host_sha256=host["host_sha256"],release_sha256=trust.sha(release))
    if settings["release_storage"]:
        profile_data["release_storage"]=settings["release_storage"]
    raw,sig=sign(profile_data,"review")
    review=dict(raw=raw,signature=sig,key=keys["review"],review_pin=trust.sha(keys["review"]),
        expected_digest=trust.sha(raw),expected_host=host["host_sha256"],expected_release=trust.sha(release),
        release_raw=release,release_signature=release_sig,publisher_key=keys["publisher"],
        publisher_pin=trust.sha(keys["publisher"]),commit=commit,minimum_sequence=1,root=bundle,
        operator_pin=operator_pin,custody_pin=trust.sha(keys["custody"]))
    profile=m.verify(**review)
    require(profile.data.get("release_storage")==settings["release_storage"],
            "monitored_fixture_signed_release_mode")
    settings["env"].update({k:val for k,val in profile.environment().items() if k in (*monitoring.ENV_KEYS,m.RELEASE_ENV)})
    # Compare actual rendered base and candidate. Both use the reviewed
    # source bytes; local CI tags are bound separately by the fixture.
    original=list(compose)
    for overlay in profile.overlays():
        compose.extend(["-f",str(bundle/overlay)])
    def render():
        return (json.loads(run(original+["config","--format","json"],timeout=15)),
                json.loads(run(compose+["config","--format","json"],timeout=15)))
    require(m.verify_rendered(profile,*render()),"monitored_fixture_render")
    return review,profile,render

def transfer_fixture_journal(controller_dir,profile):
    """Transfer only the actual committed hosted journal to root custody.

    The unprivileged hosted install driver and root publisher otherwise have
    different owners. Do not relax journal ownership or synthesize a record.
    This fixture has no later journal mutations and runs on a disposable host.
    """
    import deployment_txn as txn
    require(os.environ.get("GITHUB_ACTIONS")=="true" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            controller_dir.name=="monitored-install-controller",
            "monitored_fixture_custody_scope")
    with txn.locked(str(controller_dir)) as journal:
        record=journal.read()
        require(record["phase"]=="committed" and record["operation"]=="install_preprovisioned"
                and record["manifest_sha256"]==profile.manifest_sha256
                and record["deployment_id"]==profile.base["deployment_id"],
                "monitored_fixture_custody_record")
        require({p.name for p in controller_dir.iterdir()}=={txn.STATE,txn.LOCK},
                "monitored_fixture_custody_inventory")
        before=hashlib.sha256((controller_dir/txn.STATE).read_bytes()).hexdigest()
        # While holding the existing lock, root checks exact inode types,
        # ownership and raw record digest before fchown. No content writes.
        root_command("/usr/bin/python3","-B","-c",'''
import os,sys,stat,hashlib
path,owner,digest=sys.argv[1:]
owner=int(owner)
directory=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
    st=os.fstat(directory)
    assert st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o700
    assert set(os.listdir(directory))=={"transaction.json","transaction.lock"}
    files=[]
    try:
        for name in ("transaction.json","transaction.lock"):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
            files.append(fd)
            st=os.fstat(fd)
            assert stat.S_ISREG(st.st_mode) and st.st_uid==owner and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600
            if name=="transaction.json":
                raw=os.read(fd,16385)
                assert len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==digest
        for fd in files:
            os.fchown(fd,0,0)
            os.fsync(fd)
        os.fchown(directory,0,0)
        os.fsync(directory)
    finally:
        for fd in files:
            os.close(fd)
finally:
    os.close(directory)
''',controller_dir,os.geteuid(),before)
    # Lock has now been released. Verify the actual unchanged record under
    # root custody, rather than copying or fabricating a second journal.
    actual=hashlib.sha256(root_command("/usr/bin/cat",controller_dir/txn.STATE)).hexdigest()
    require(actual==before,"monitored_fixture_custody_bytes")
    require(root_command("/usr/bin/stat","-c","%u:%g:%a",controller_dir).decode().strip()=="0:0:700",
            "monitored_fixture_custody_owner")
    print("U3_REAL_INSTALL_JOURNAL_ROOT_CUSTODY_UNCHANGED PASS",flush=True)

def verify_owner_page(root,profile,controller_dir,ids,env,run,here):
    transfer_fixture_journal(controller_dir,profile)
    # The real collectors publish through the same paths mounted into origin.
    work=root/"monitored-publication"
    work.mkdir(mode=0o700)
    node=work/"node"
    binding=work/"cloud-controller-binding.json"
    pin=work/"cloud-runtime-binding.json"
    fence=work/"cloud-publication.lock"
    for path,data,mode in (
        (fence,"","0400"),
        (node,profile.data["node_id"]+"\n","0444"),
        (binding,json.dumps(dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256)),"0400"),
        (pin,json.dumps(dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256,
                            ids=ids,images=profile.images)),"0400")):
        src=path.with_suffix(".source")
        src.write_text(data)
        root_command("/usr/bin/install","-o","0","-g","0","-m",mode,src,path)
        src.unlink()
    root_command("/usr/bin/chown","0:0",work)
    def publish(uid,module,call,*args):
        root_command("/usr/bin/setpriv","--reuid",str(uid),"--regid","65532","--clear-groups","--no-new-privs",
            "/usr/bin/python3","-B","-c","import sys; sys.path.insert(0,sys.argv[1]); import "+module+
            " as p; "+call,here,*args)
    # Resource UID cannot traverse the fixture's private root. Copy only
    # the public node identifier and reviewed collector files into a
    # dedicated traversable hosted directory (no secrets).
    import tempfile
    with tempfile.TemporaryDirectory(prefix="chezhi-monitored-public-",dir="/tmp") as directory:
        public=Path(directory)
        public.chmod(0o755)
        for name in ("cloud_host_resources.py","cloud_resource_publish.py"):
            shutil.copyfile(here/name,public/name)
            (public/name).chmod(0o644)
        root_command("/usr/bin/install","-o","0","-g","0","-m","0444",node,public/"node")
        root_command("/usr/bin/setpriv","--reuid=65530","--regid=65532","--clear-groups","--no-new-privs",
            "/usr/bin/python3","-B","-c",
            "import sys; sys.path.insert(0,sys.argv[1]); import cloud_resource_publish as p; p.publish(p.DIRECTORY,sys.argv[2])",
            public,public/"node")
    # Real root lock contention, before either snapshot is published.
    # Use both actual entrypoints under the same exclusive inode; never
    # create or touch the production lock path in a disposable fixture.
    root_command("/usr/bin/python3","-B","-c",r'''
import sys
sys.path.insert(0,sys.argv[1])
import cloud_controller_publish as c
import cloud_runtime_publish as r
from compose_plan import Hold
with c.publication_fence(sys.argv[5],exclusive=True) as check:
    for publish,args in (
        (c.publish,(c.DIRECTORY,sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[5])),
        (r.publish,(r.DIRECTORY,sys.argv[3],sys.argv[6],sys.argv[4],sys.argv[5])),
    ):
        # Match the production effective group without modifying ownership.
        import os
        os.setegid(65532)
        try:
            try:
                publish(*args)
            except Hold as exc:
                if str(exc)!="cloud_publication_fence_busy":
                    raise
            else:
                raise RuntimeError("monitored_fixture_publisher_entered_exclusive_fence")
        finally:
            os.setegid(0)
        if check() is not True:
            raise RuntimeError("monitored_fixture_exclusive_fence_lost")
''',here,controller_dir,node,binding,fence,pin)
    print("U3_REAL_MONITORED_BOTH_PUBLISHERS_EXCLUSIVE_FENCE_DENIAL PASS",flush=True)
    # After releasing the exclusive lock, a persistent marker must still
    # block both real entrypoints. No production path is touched. Removal
    # below is strictly disposable-fixture cleanup, not a recovery API.
    root_command("/usr/bin/python3","-B","-c",r'''
import os,sys
sys.path.insert(0,sys.argv[1])
import cloud_controller_publish as c
import cloud_runtime_publish as r
from compose_plan import Hold
marker=sys.argv[5]+".blocked"
with c.publication_fence(sys.argv[5],exclusive=True):
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    directory=os.open(os.path.dirname(marker),os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
try:
    for publish,args in (
        (c.publish,(c.DIRECTORY,sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[5])),
        (r.publish,(r.DIRECTORY,sys.argv[3],sys.argv[6],sys.argv[4],sys.argv[5])),
    ):
        os.setegid(65532)
        try:
            try:
                publish(*args)
            except Hold as exc:
                if str(exc)!="cloud_publication_inhibited":
                    raise
            else:
                raise RuntimeError("monitored_fixture_inhibited_publisher_entered")
        finally:
            os.setegid(0)
finally:
    # Only the marker just created in this disposable fixture.
    with c.publication_fence(sys.argv[5],exclusive=True):
        os.unlink(marker)
''',here,controller_dir,node,binding,fence,pin)
    print("U3_REAL_MONITORED_BOTH_PUBLISHERS_PERSISTENT_INHIBITOR_DENIAL PASS",flush=True)
    publish(0,"cloud_controller_publish","p.publish(p.DIRECTORY,*sys.argv[2:])",controller_dir,node,binding,fence)
    publish(0,"cloud_runtime_publish","p.publish(p.DIRECTORY,*sys.argv[2:])",node,pin,binding,fence)
    # Verify each independent host snapshot before checking the HTML. Only
    # fixed error codes enter CI; never dump the page, cookies, IDs or secrets.
    resource=json.loads(root_command("/usr/bin/cat","/run/chezhi-cloud-metrics/host-resources.json"))
    require(resource["schema"]=="chezhi.cloud.host-resources.v1" and resource["node_id"]==profile.data["node_id"]
            and resource["memory"] is not None,"monitored_fixture_resource_snapshot")
    controller=json.loads(root_command("/usr/bin/cat","/run/chezhi-cloud-controller-status/controller-status.json"))
    require(controller["state"]=="recorded","monitored_fixture_controller_state_"+controller["state"])
    require(controller["lifecycle"]=="install_recorded" and controller["manifest_sha256"]==profile.manifest_sha256,
            "monitored_fixture_controller_snapshot")
    runtime=json.loads(root_command("/usr/bin/cat","/run/chezhi-cloud-runtime-status/runtime-status.json"))
    require(runtime["manifest_sha256"]==profile.manifest_sha256 and
            all(x["state"]=="running" for x in runtime["roles"].values()),
            "monitored_fixture_runtime_snapshot")
    require(runtime["roles"]["postgres"]["health"]=="healthy","monitored_fixture_pg_health")
    require(runtime["roles"]["private-unix"]["health"]=="not_configured","monitored_fixture_broker_health")
    print("U3_REAL_MONITORED_THREE_HOST_PUBLICATIONS_VERIFIED PASS",flush=True)
    class Probe: pass
    f=Probe()
    f.env=env
    def request(route,**kwargs):
        return relay_exchange(f,str(root/"probe-admin-ca"),profile.base["hosts"]["admin"],route,
            container=ids["admin-gateway"],identity=(str(root/"private-client-fixture/fixture-other.pem"),
            str(root/"private-client-fixture/fixture-other.key")),**kwargs)
    require(request("/?view=server")[0]==303,"monitored_fixture_anonymous")
    status,_,page=request("/login")
    require(status==200,"monitored_fixture_login")
    password=(root/"bootstrap/secrets/owner-password").read_text().strip()
    status,headers,_=request("/login",fields=dict(username="admin",password=password,login_csrf=token(page,"login_csrf")))
    require(status==303,"monitored_fixture_owner_login")
    parsed=SimpleCookie()
    for header in headers.get_all("Set-Cookie") or []:
        parsed.load(header)
    require("__Host-chezhi_admin" in parsed,"monitored_fixture_cookie")
    session=parsed["__Host-chezhi_admin"]
    status,_,body=request("/?view=server",cookie=session.key+"="+session.value)
    require(status==200,"monitored_fixture_owner_http_"+str(status))
    for label,code in (
        ("宿主资源采样可用","resource"),("安装已记录","controller"),
        ("Docker 健康检查通过","health"),("容器运行中","running"),
        ("未配置健康检查","unconfigured_health"),("云端管理工作台","cloud_ui"),
    ):
        require(label in body,"monitored_fixture_owner_missing_"+code)
    require("云服务器采集器尚未接入" not in body and "云服务器采样已过期" not in body,
            "monitored_fixture_owner_stale_or_missing")
    print("U3_REAL_MONITORED_ORIGIN_OWNER_MTLS_HTTP_METRICS PASS",flush=True)
