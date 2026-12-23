"""Hosted-only actual dedicated SSH policy and V2 mTLS fixture."""
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import time

import compose_lifecycle_fixture as base
import private_ssh_policy as policy
from compose_plan import require
from private_ssh_fixture import root as admin, absent
from host_probe_fixture import relay_exchange


def verify_ssh_policy_fixture(root,manifest,helper_digest,env):
    base.fixture_scope(root,os.environ)
    uid,gid=(manifest["private_admin"][k] for k in ("peer_uid","peer_gid"))
    require(absent(pwd.getpwnam,policy.USER) and absent(pwd.getpwuid,uid)
            and absent(grp.getgrnam,policy.USER) and absent(grp.getgrgid,gid),
            "private_v2_ssh_identity_exists")
    require(all(not os.path.lexists(p) for p in (policy.CONFIG,policy.KEYS,policy.HOST_KEY,Path(policy.PID))),
            "private_v2_ssh_existing_paths")
    work=root/"v2-ssh-policy"
    work.mkdir(mode=0o700)
    for name in ("host","client","foreign"):
        subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(work/name)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1",0))
        port=reserve.getsockname()[1]
    md=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    p=dict(schema=policy.SCHEMA,deployment_id=manifest["deployment_id"],manifest_sha256=md,
           peer_uid=uid,peer_gid=gid,listen_ipv4="127.0.0.1",port=port,
           client_key_sha256=policy.key_blob((work/"client.pub").read_bytes()),
           host_key_sha256=policy.key_blob((work/"host.pub").read_bytes()))
    raw=json.dumps(p,separators=(",",":")).encode()
    pin=hashlib.sha256(raw).hexdigest()
    p=policy.validate(raw,pin,manifest,md)
    payload=json.dumps(dict(policy=raw.decode(),pin=pin,manifest=manifest,md=md,helper=helper_digest)).encode()
    (work/"conf").write_bytes(policy.render(p))
    def key(name):
        return b"restrict "+b" ".join((work/(name+".pub")).read_bytes().split()[:2])+b"\n"
    (work/"allowed").write_bytes(key("client"))
    (work/"wrong").write_bytes(key("foreign"))
    group_created=user_created=privsep_created=False
    created=[]
    proc=None
    privsep=Path("/run/sshd")
    def install(src,dest,mode):
        admin("/usr/bin/install","-o",0,"-g",0,"-m",mode,src,dest)
    def check(reason=None):
        program="""
import json,sys
from compose_plan import Hold
import private_ssh_policy as p
d=json.load(sys.stdin)
try:
    p.verify_local(d["policy"].encode(),d["pin"],d["manifest"],d["md"],d["helper"])
except Hold as exc:
    print(str(exc))
    sys.exit(1)
print("ssh_local_policy_verified")
"""
        r=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/env","PYTHONDONTWRITEBYTECODE=1",
            "PYTHONPATH="+str(Path(__file__).resolve().parent),"/usr/bin/python3","-c",program],
            input=payload,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        code=r.stdout.decode("ascii",errors="replace").strip()
        import re
        safe=code if re.fullmatch(r"[a-z0-9_]{1,96}",code) else "no_controlled_code"
        require(r.returncode==(0 if reason is None else 1) and code==(reason or "ssh_local_policy_verified"),
                "private_v2_ssh_policy_rc_"+str(r.returncode)+"_"+safe)
    try:
        admin("/usr/sbin/groupadd","-g",gid,policy.USER)
        group_created=True
        password_hash=subprocess.run(["/usr/bin/openssl","passwd","-6","-stdin"],
             input=(secrets.token_hex(32)+"\n").encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
             check=True,timeout=10).stdout.decode().strip()
        admin("/usr/sbin/useradd","--no-log-init","-M","-N","-u",uid,"-g",policy.USER,
              "-d",policy.HOME,"-s","/bin/sh","-p",password_hash,policy.USER)
        user_created=True
        for src,dest,mode in ((work/"conf",policy.CONFIG,"0600"),(work/"host",policy.HOST_KEY,"0600"),
                              (work/"allowed",policy.KEYS,"0644")):
            install(src,dest,mode)
            created.append(dest)
        if not os.path.lexists(privsep):
            admin("/usr/bin/mkdir","-m","0755",privsep)
            privsep_created=True
        check()
        install(work/"wrong",policy.KEYS,"0644")
        check("private_ssh_client_key_pin")
        install(work/"allowed",policy.KEYS,"0644")
        admin("/usr/bin/chmod","0664",policy.KEYS)
        check("private_ssh_file_permissions")
        admin("/usr/bin/chmod","0644",policy.KEYS)
        install(work/"foreign",policy.HOST_KEY,"0600")
        check("private_ssh_host_key_pin")
        install(work/"host",policy.HOST_KEY,"0600")
        (work/"bad-conf").write_bytes(policy.render(p).replace(b"PermitTTY no",b"PermitTTY yes"))
        install(work/"bad-conf",policy.CONFIG,"0600")
        check("private_ssh_config_exact")
        install(work/"conf",policy.CONFIG,"0600")
        check()
        (work/"known_hosts").write_text(f"[127.0.0.1]:{port} "+(work/"host.pub").read_text().strip()+"\n")
        proc=subprocess.Popen(["/usr/bin/sudo","-n","/usr/sbin/sshd","-D","-e","-f",str(policy.CONFIG)],
             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+10
        while True:
            require(proc.poll() is None and time.monotonic()<deadline,"private_v2_ssh_daemon_start")
            if Path(policy.PID).exists():
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=.25):
                        break
                except OSError:
                    pass
            time.sleep(.1)
        def client(name):
            return ["/usr/bin/ssh","-F","none","-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes",
                    "-o","IdentityAgent=none","-o","StrictHostKeyChecking=yes",
                    "-o","UserKnownHostsFile="+str(work/"known_hosts"),"-o","GlobalKnownHostsFile=none",
                    "-o","UpdateHostKeys=no","-o","ConnectTimeout=5","-p",str(port),
                    "-i",str(work/name),"-l",policy.USER,"127.0.0.1","chezhi-admin-connect-v1"]
        class Probe:
            pass
        probe=Probe()
        probe.env=env
        identity=(str(root/"private-client-fixture/fixture-other.pem"),str(root/"private-client-fixture/fixture-other.key"))
        status,_,body=relay_exchange(probe,str(root/"probe-admin-ca"),manifest["hosts"]["admin"],
            "/login",identity=identity,fixture_command=client("client"))
        require(status==200 and 'name="login_csrf"' in body,"private_v2_ssh_real_mtls")
        result=subprocess.run(client("foreign"),input=b"",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        require(result.returncode==255 and not result.stdout and b"Permission denied" in result.stderr,
                "private_v2_ssh_foreign_key")
        check()
        print("L4_V2_REAL_SSH_PINNED_ACCOUNT_CONFIG_KEY_AND_MTLS PASS",flush=True)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if user_created:
            admin("/usr/sbin/userdel",policy.USER)
        if group_created and not absent(grp.getgrnam,policy.USER):
            require(grp.getgrnam(policy.USER).gr_gid==gid,"private_v2_ssh_cleanup_group")
            admin("/usr/sbin/groupdel",policy.USER)
        for path in created:
            admin("/usr/bin/rm","-f","--",path)
        if privsep_created:
            admin("/usr/bin/rmdir",privsep)
        require(absent(pwd.getpwuid,uid) and absent(grp.getgrgid,gid) and
                not os.path.lexists(policy.PID),"private_v2_ssh_cleanup")
