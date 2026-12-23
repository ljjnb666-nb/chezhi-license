"""Read-only dedicated SSH service policy, independently pinned by operator.

No installation, account changes, SSH reload or production authorization.
A point-in-time file/configuration observation is not proof of the live daemon,
external firewall, sudo policy, or custody of the client's private key.
"""
import base64
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess

import private_deployment_contract as contract
from private_host_binding import HELPER_PATH, trusted_directory, verify_helper_digest
from compose_plan import require, exact_keys, HEX
import release_trust as trust

SCHEMA="chezhi.private.ssh.policy.v1"
USER="chezhi-admin-link"
HOME=HELPER_PATH.parent
CONFIG=HOME/"sshd_config"
KEYS=HOME/"authorized_keys"
HOST_KEY=HOME/"host.key"
PID="/run/chezhi-private-admin-sshd.pid"
FIELDS=("schema","deployment_id","manifest_sha256","peer_uid","peer_gid","listen_ipv4",
        "port","client_key_sha256","host_key_sha256")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}


def validate(raw,expected_digest,manifest,manifest_digest):
    m=contract.validate_manifest(json.dumps(manifest))
    require(isinstance(raw,bytes) and 0<len(raw)<=4096 and trust.match(HEX,expected_digest)
            and trust.sha(raw)==expected_digest,"private_ssh_policy_pin")
    p=contract.parse(raw)
    require(exact_keys(p,FIELDS) and p["schema"]==SCHEMA
            and trust.match(HEX,manifest_digest) and p["manifest_sha256"]==manifest_digest
            and p["deployment_id"]==m["deployment_id"],"private_ssh_policy_binding")
    for key in ("peer_uid","peer_gid"):
        require(type(p[key]) is int and p[key]==m["private_admin"][key],"private_ssh_policy_identity")
    for key in ("client_key_sha256","host_key_sha256"):
        require(trust.match(HEX,p[key]) and p[key]!="0"*64,"private_ssh_policy_key_pin")
    require(p["client_key_sha256"]!=p["host_key_sha256"],"private_ssh_policy_key_reuse")
    try:
        addr=ipaddress.IPv4Address(p["listen_ipv4"])
    except (ValueError,TypeError):
        require(False,"private_ssh_policy_listen")
    require(str(addr)==p["listen_ipv4"] and any(addr in ipaddress.IPv4Network(n) for n in
            ("127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10"))
            and type(p["port"]) is int and 1024<=p["port"]<=65535,"private_ssh_policy_listen")
    return p


def key_blob(raw, *, restricted=False):
    parts=raw.strip().split()
    if restricted:
        require(len(parts)==3 and parts[0]==b"restrict","private_ssh_authorized_key_contract")
        parts=parts[1:]
    require(len(parts)>=2 and parts[0]==b"ssh-ed25519","private_ssh_key_type")
    try:
        blob=base64.b64decode(parts[1],validate=True)
    except (ValueError,TypeError):
        require(False,"private_ssh_key_encoding")
    require(len(blob)==51 and blob[:19]==b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
            and base64.b64encode(blob)==parts[1],"private_ssh_key_blob")
    if restricted:
        require(raw==b"restrict ssh-ed25519 "+parts[1]+b"\n","private_ssh_authorized_key_exact")
    return hashlib.sha256(blob).hexdigest()


def render(p):
    # Only call after validate: no arbitrary options, includes or Match blocks.
    lines=[
        "AddressFamily inet","ListenAddress "+p["listen_ipv4"],"Port "+str(p["port"]),
        "HostKey "+str(HOST_KEY),"HostKeyAlgorithms ssh-ed25519","PidFile "+PID,
        "AllowUsers "+USER,"PermitRootLogin no","UsePAM no",
        "PubkeyAuthentication yes","PubkeyAcceptedAlgorithms ssh-ed25519","AuthenticationMethods publickey",
        "PasswordAuthentication no","KbdInteractiveAuthentication no","PermitEmptyPasswords no",
        "HostbasedAuthentication no","AuthorizedKeysFile "+str(KEYS),"AuthorizedKeysCommand none",
        "TrustedUserCAKeys none","StrictModes yes","ForceCommand "+str(HELPER_PATH)+" connect",
        "DisableForwarding yes","AllowTcpForwarding no","AllowStreamLocalForwarding no",
        "AllowAgentForwarding no","X11Forwarding no","GatewayPorts no","PermitTunnel no",
        "PermitOpen none","PermitListen none","PermitTTY no","PermitUserEnvironment no","PermitUserRC no",
        "PrintMotd no","PrintLastLog no","MaxSessions 1","MaxAuthTries 2","LoginGraceTime 10","LogLevel ERROR"]
    return ("\n".join(lines)+"\n").encode("ascii")


def protected(path, mode):
    require(path.resolve()==path and all(trusted_directory(x) for x in path.parents),
            "private_ssh_file_ancestors")
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0
            and stat.S_IMODE(info.st_mode)==mode and info.st_nlink==1
            and 0<info.st_size<=8192,"private_ssh_file_permissions")
    return info


def read(path, mode):
    before=protected(path,mode)
    raw=trust.read_regular(path,8192,private=(mode==0o600))
    after=protected(path,mode)
    require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns
            and before.st_ctime_ns==after.st_ctime_ns,"private_ssh_file_changed")
    return raw


def local_account(p):
    try:
        record=pwd.getpwnam(USER)
        group=grp.getgrgid(p["peer_gid"])
    except KeyError:
        require(False,"private_ssh_account_missing")
    require(record.pw_uid==p["peer_uid"] and record.pw_gid==p["peer_gid"]
            and record.pw_dir==str(HOME) and record.pw_shell=="/bin/sh"
            and os.getgrouplist(USER,p["peer_gid"])==[p["peer_gid"]]
            and set(group.gr_mem).issubset({USER})
            and {u.pw_name for u in pwd.getpwall() if u.pw_uid==p["peer_uid"] or u.pw_gid==p["peer_gid"]}=={USER},
            "private_ssh_account_boundary")


def command(argv):
    result=subprocess.run(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=10,check=True)
    require(len(result.stdout)<=32768,"private_ssh_command_output")
    return result.stdout


def verify_local(raw,expected_digest,manifest,manifest_digest,helper_digest):
    p=validate(raw,expected_digest,manifest,manifest_digest)
    require(os.geteuid()==0,"private_ssh_root_observation_required")
    verify_helper_digest(helper_digest)
    local_account(p)
    require(read(CONFIG,0o600)==render(p),"private_ssh_config_exact")
    require(key_blob(read(KEYS,0o644),restricted=True)==p["client_key_sha256"],"private_ssh_client_key_pin")
    before=protected(HOST_KEY,0o600)
    public=command(["/usr/bin/ssh-keygen","-y","-f",str(HOST_KEY)])
    after=protected(HOST_KEY,0o600)
    require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns
            and before.st_ctime_ns==after.st_ctime_ns,"private_ssh_host_key_changed")
    require(key_blob(public)==p["host_key_sha256"],"private_ssh_host_key_pin")
    command(["/usr/sbin/sshd","-t","-f",str(CONFIG)])
    output=command(["/usr/sbin/sshd","-T","-f",str(CONFIG),"-C",
                    "user="+USER+",host=localhost,addr="+p["listen_ipv4"]]).decode("ascii")
    lines=output.splitlines()
    for name,value in (("listenaddress",p["listen_ipv4"]+":"+str(p["port"])),
        ("forcecommand",str(HELPER_PATH)+" connect"),("authorizedkeysfile",str(KEYS)),
        ("hostkey",str(HOST_KEY)),("allowusers",USER),("authenticationmethods","publickey"),
        ("passwordauthentication","no"),("kbdinteractiveauthentication","no"),("disableforwarding","yes"),
        ("permittty","no"),("permituserenvironment","no"),("permituserrc","no"),("permitrootlogin","no"),
        ("allowtcpforwarding","no")):
        require([x for x in lines if x.startswith(name+" ")]==[name+" "+value],
                "private_ssh_effective_"+name)
    require(read(CONFIG,0o600)==render(p) and
            key_blob(read(KEYS,0o644),restricted=True)==p["client_key_sha256"],"private_ssh_policy_changed")
    local_account(p)
    return {"state":"ssh_local_policy_verified","deployment_authorized":False,"production_ready":False,
            "live_daemon_verified":False,"external_fence_verified":False}
