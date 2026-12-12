"""Hosted-only monitored profile and actual owner HTTP check.

Locally built image tags and ephemeral signer keys are synthetic provenance.
Do not run on a real deployment host. No release or custody claim.
"""
import json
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
    raw,sig=sign(dict(schema=m.SCHEMA,scope=m.SCOPE,base_manifest=manifest,node_id=node,
        host_sha256=host["host_sha256"],release_sha256=trust.sha(release)),"review")
    review=dict(raw=raw,signature=sig,key=keys["review"],review_pin=trust.sha(keys["review"]),
        expected_digest=trust.sha(raw),expected_host=host["host_sha256"],expected_release=trust.sha(release),
        release_raw=release,release_signature=release_sig,publisher_key=keys["publisher"],
        publisher_pin=trust.sha(keys["publisher"]),commit=commit,minimum_sequence=1,root=bundle,
        operator_pin=operator_pin,custody_pin=trust.sha(keys["custody"]))
    profile=m.verify(**review)
    settings["env"].update(monitoring.expected_env(node,manifest["deployment_id"],profile.manifest_sha256))
    # Compare actual rendered base and candidate. Both use the reviewed
    # source bytes; local CI tags are bound separately by the fixture.
    original=list(compose)
    compose.extend(["-f",str(bundle/m.OVERLAY)])
    def render():
        return (json.loads(run(original+["config","--format","json"],timeout=15)),
                json.loads(run(compose+["config","--format","json"],timeout=15)))
    require(m.verify_rendered(profile,*render()),"monitored_fixture_render")
    return review,profile,render

def verify_owner_page(root,profile,controller_dir,ids,env,run,here):
    # The real collectors publish through the same paths mounted into origin.
    work=root/"monitored-publication"
    work.mkdir(mode=0o700)
    node=work/"node"
    binding=work/"binding"
    pin=work/"pin"
    for path,data,mode in (
        (node,profile.data["node_id"]+"\n","0444"),
        (binding,json.dumps(dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256)),"0400"),
        (pin,json.dumps(dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256,
                            ids=ids,images=profile.images)),"0400")):
        src=path.with_suffix(".source")
        src.write_text(data)
        root_command("/usr/bin/install","-o","0","-g","0","-m",mode,src,path)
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
    publish(0,"cloud_controller_publish","p.publish(p.DIRECTORY,*sys.argv[2:])",controller_dir,node,binding)
    publish(0,"cloud_runtime_publish","p.publish(p.DIRECTORY,*sys.argv[2:])",node,pin,binding)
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
    require(status==200 and all(x in body for x in ("宿主资源采样可用","安装已记录","Docker 健康检查通过",
        "容器运行中","未配置健康检查","云端管理工作台")),"monitored_fixture_real_owner_metrics")
    print("U3_REAL_MONITORED_ORIGIN_OWNER_MTLS_HTTP_METRICS PASS",flush=True)
