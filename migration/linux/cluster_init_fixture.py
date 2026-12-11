#!/usr/bin/env python3
"""Hosted CI only: create a labelled synthetic PG18 cluster under durable intent."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

from compose_plan import Hold, require
from compose_lifecycle_fixture import Fixture, fixture_scope, digest
from deployment_txn import locked, PLANS
import fresh_inputs

OP="create_cluster"
HERE=Path(__file__).resolve().parent


class Cluster(Fixture):
    def __init__(self,root):
        self.root=root
        self.project=fixture_scope(root,os.environ)
        self.env={"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C"}
        self.image=os.environ["CHEZHI_PG_IMAGE"]
        self.image_id=self.run(["image","inspect","--format","{{.Id}}",self.image])
        require(re.fullmatch(r"sha256:[0-9a-f]{64}",self.image_id),"cluster_image")
        self.volume=self.project+"-data"
        self.network=self.project+"-net"
        self.name=self.project+"-pg"
        identity=hashlib.sha256(self.project.encode()).hexdigest()[:32]
        require(fresh_inputs.prepare(str(root/"bootstrap"),identity)["state"]=="committed","cluster_bootstrap")
        with locked(str(root/"bootstrap")) as journal:
            record=fresh_inputs.read_state(journal.directory)
            self.bundle=record["bundle_sha256"]
        self.binding=(secrets.token_hex(16),digest(self.project)[:32],
                      digest([self.project,self.image,self.image_id,self.bundle]))

    def stage(self,volume=False,network=False,container=False):
        volumes=self.run(["volume","ls","-q","--filter","name="+self.volume]).splitlines()
        require(volumes==([self.volume] if volume else []),"cluster_volume_inventory")
        networks=self.run(["network","ls","--format","{{.Name}}","--filter","name=^"+self.network+"$"]).splitlines()
        require(networks==([self.network] if network else []),"cluster_network_inventory")
        ids=self.run(["ps","-aq","--no-trunc","--filter","name=^/"+self.name+"$"]).splitlines()
        require(len(ids)==int(container),"cluster_container_inventory")
        require(not self.run(["ps","-aq","--filter","label=com.docker.compose.project="+self.project]),
                "cluster_compose_exists")
        if volume:
            v=json.loads(self.run(["volume","inspect","--format","{{json .}}",self.volume]))
            require(v["Name"]==self.volume and v["Driver"]=="local" and v["Scope"]=="local"
                    and not v.get("Options") and (v.get("Labels") or {}).get("com.chezhi.fixture-project")==self.project,
                    "cluster_volume_identity")
            require(self.run(["ps","-aq","--no-trunc","--filter","volume="+self.volume]).splitlines()==ids,
                    "cluster_foreign_volume_user")
        if network:
            n=json.loads(self.run(["network","inspect","--format","{{json .}}",self.network]))
            require(n["Internal"] is True and n["Driver"]=="bridge"
                    and set((n.get("Containers") or {}).keys())==set(ids),"cluster_network_boundary")
        if not container:
            return None
        cid=ids[0]
        item=json.loads(self.run(["container","inspect","--format","{{json .}}",cid]))
        host=item["HostConfig"]
        require(re.fullmatch(r"[0-9a-f]{64}",cid) and item["Id"]==cid and item["Name"]=="/"+self.name
                and item["Image"]==self.image_id and item["State"]["Status"]=="running"
                and not item["State"].get("OOMKilled") and host["NetworkMode"]==self.network
                and not host.get("Privileged") and not host.get("PortBindings") and host["Memory"]==384*1024*1024
                and host["PidsLimit"]==128,"cluster_container_identity")
        mounts=item["Mounts"]
        require(len(mounts)==4 and any(m["Type"]=="volume" and m["Name"]==self.volume
                    and m["Destination"]=="/var/lib/postgresql" and m["RW"] for m in mounts),"cluster_data_mount")
        for name in ("cluster-admin-password","pg-password","runtime-password"):
            require(any(m["Type"]=="bind" and m["Source"]==str(self.root/name)
                        and m["Destination"]=="/run/"+name and not m["RW"] for m in mounts),"cluster_password_mount")
        return cid

    def sql(self,role,query):
        require(role in ("chezhi_cluster_admin","chezhi_migrator"),"cluster_role")
        password="cluster-admin-password" if role=="chezhi_cluster_admin" else "pg-password"
        return self.run(["exec",self.name,"sh","-ec",
                         'export PGPASSWORD="$(cat "/run/$1")"; shift; exec psql -X -w -h 127.0.0.1 -p 55439 -d chezhi -v ON_ERROR_STOP=1 "$@"',
                         "sh",password,"-U",role,"-Atqc",query])

    def physical(self,role):
        value=self.sql(role,"SELECT system_identifier::text || ':' || (SELECT oid FROM pg_database WHERE datname=current_database())::text FROM pg_control_system()")
        require(re.fullmatch(r"[1-9][0-9]{9,19}:[1-9][0-9]{0,9}",value),"cluster_physical_identity")
        return value

    def owner(self):
        require(self.sql("chezhi_migrator","SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid) FROM pg_roles WHERE rolname=current_user")=="t",
                "cluster_migrator_privileges")
        require(self.sql("chezhi_migrator","SELECT pg_get_userbyid(datdba)=current_user FROM pg_database WHERE datname=current_database()")=="t",
                "cluster_migrator_owner")
        return self.physical("chezhi_migrator")

    def action(self,step):
        env=dict(self.env,**{k:os.environ[k] for k in ("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","RUNNER_TEMP")})
        env["DOCKER_HOST"]="unix:///var/run/docker.sock"
        subprocess.run(["/bin/bash",str(HERE/"test-v12-cluster-step.sh"),str(self.root),self.project,self.image,step],
                       env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       timeout=120,check=True)

    def apply(self,step,binding):
        require(binding==self.binding,"cluster_binding")
        if step=="verify_absent":
            self.stage()
        elif step=="create_volume":
            self.stage()
            self.run(["volume","create","--label","com.chezhi.fixture-project="+self.project,self.volume])
        elif step=="create_network":
            self.stage(True)
            self.run(["network","create","--internal",self.network])
        elif step=="boot_cluster":
            self.stage(True,True)
            self.action(step)
        elif step=="provision_migrator":
            self.stage(True,True,True)
            require(self.sql("chezhi_cluster_admin","SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname='chezhi_migrator')")=="t","cluster_existing_migrator")
            self.action(step)
        elif step=="verify_cluster":
            self.stage(True,True,True)
        else:
            raise Hold("cluster_unknown_step")

    def observe(self,step,binding):
        require(binding==self.binding,"cluster_binding")
        if step=="verify_absent":
            value=self.stage()
        elif step=="create_volume":
            self.stage(True)
            value=self.volume
        elif step=="create_network":
            self.stage(True,True)
            value=self.network
        elif step=="boot_cluster":
            value=[self.stage(True,True,True),self.physical("chezhi_cluster_admin")]
        elif step in ("provision_migrator","verify_cluster"):
            value=[self.stage(True,True,True),self.owner()]
        else:
            raise Hold("cluster_unknown_step")
        return digest([binding,step,value])


def verify_committed(root,project,cid,physical):
    """Bind application database initialization to the committed cluster observation."""
    with locked(str(root/"cluster-controller")) as journal:
        record=journal.read()
        require(record is not None and record["operation"]==OP and record["phase"]=="committed"
                and record["deployment_id"]==digest(project)[:32],"cluster_commit_missing")
        binding=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        require(record["receipts"][-1]["evidence_sha256"]==digest([binding,"verify_cluster",[cid,physical]]),
                "cluster_committed_identity_changed")
    return True


def main(root):
    cluster=Cluster(root)
    directory=root/"cluster-controller"
    directory.mkdir(mode=0o700)
    binding=cluster.binding
    with locked(str(directory)) as journal:
        journal.begin(*binding,OP)
        def lost_ack(step,ctx):
            cluster.apply(step,ctx)
            if step=="boot_cluster":
                raise InterruptedError("fixture lost cluster creation acknowledgement")
        try:
            while journal.read()["phase"]!="committed":
                journal.advance(*binding,lost_ack,cluster.observe)
        except InterruptedError:
            require(journal.read()["phase"]=="pending" and len(journal.read()["receipts"])==3,
                    "cluster_pending_boot")
        else:
            raise Hold("cluster_interrupt_missing")
        original=cluster.stage(True,True,True)
        physical=cluster.physical("chezhi_cluster_admin")
    subprocess.run([sys.executable,str(Path(__file__).resolve()),"--resume",str(root)],check=True,
                   timeout=300,stdin=subprocess.DEVNULL)
    require(cluster.stage(True,True,True)==original and cluster.owner()==physical,"cluster_recreated")
    verify_committed(root,cluster.project,original,physical)
    print("compose_fresh_cluster_transaction PASS",flush=True)


def resume(root):
    cluster=Cluster(root)
    with locked(str(root/"cluster-controller")) as journal:
        record=journal.read()
        require(record is not None and record["operation"]==OP and record["phase"]=="pending"
                and len(record["receipts"])==3,"cluster_resume_state")
        cluster.binding=(record["transaction_id"],*cluster.binding[1:])
        journal.bound(*cluster.binding)
        def deny(*_):
            raise AssertionError("uncertain cluster boot replayed")
        try:
            journal.advance(*cluster.binding,deny,deny)
        except Hold as exc:
            require(str(exc)=="journal_pending_requires_reconciliation","cluster_replay_denial")
        else:
            raise Hold("cluster_replay_allowed")
        journal.reconcile(*cluster.binding,cluster.observe)
        while journal.read()["phase"]!="committed":
            journal.advance(*cluster.binding,cluster.apply,cluster.observe)
    print("compose_fresh_cluster_cold_boot_reconcile PASS",flush=True)


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--resume":
            resume(Path(sys.argv[2]))
        else:
            require(len(sys.argv)==2,"cluster_fixture_root")
            main(Path(sys.argv[1]))
    except (Hold,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        print("compose_cluster_fixture HOLD "+(str(exc) if isinstance(exc,Hold) else "invalid_or_io"),file=sys.stderr)
        raise SystemExit(1)
