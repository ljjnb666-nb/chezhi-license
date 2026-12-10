#!/usr/bin/env python3
"""Hosted CI-only database initialization from an empty, already booted PG18."""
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
from cluster_init_fixture import verify_committed

HERE=Path(__file__).resolve().parent
OP="initialize_database"


class Bootstrap(Fixture):
    def __init__(self,root):
        self.root=root
        self.project=fixture_scope(root,os.environ)
        self.env={"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C"}
        self.deployment_id=digest(self.project)[:32]
        # The existing bootstrap uses SHA256 of raw project bytes, not JSON.
        import hashlib
        identity=hashlib.sha256(self.project.encode()).hexdigest()[:32]
        self.public=fresh_inputs.signing_public(str(root/"bootstrap"),identity)
        with locked(str(root/"bootstrap")) as journal:
            record=fresh_inputs.read_state(journal.directory)
            require(record["phase"]=="committed","db_init_bootstrap")
            self.bundle_digest=record["bundle_sha256"]
        self.pg_id=self.inventory()
        self.physical=self.command("observe","physical")
        require(re.fullmatch(r"[1-9][0-9]{9,19}:[1-9][0-9]{0,9}",self.physical),"db_init_physical_identity")
        verify_committed(root,self.project,self.pg_id,self.physical)
        self.manifest=digest([self.project,self.pg_id,self.physical,self.bundle_digest,self.public])
        self.binding=(secrets.token_hex(16),self.deployment_id,self.manifest)

    def inventory(self):
        name=self.project+"-pg"
        data=json.loads(self.run(["container","inspect","--format","{{json .}}",name]))
        host=data["HostConfig"]
        require(data["Name"]=="/"+name and data["State"]["Status"]=="running"
                and not data["State"].get("OOMKilled") and not host.get("PortBindings")
                and not host.get("Privileged") and host["NetworkMode"]==self.project+"-net"
                and data["Image"]==self.run(["image","inspect","--format","{{.Id}}",os.environ["CHEZHI_PG_IMAGE"]]),
                "db_init_container")
        cid=data["Id"]
        require(re.fullmatch(r"[0-9a-f]{64}",cid),"db_init_container_id")
        volume=os.environ["CHEZHI_PG_VOLUME"]
        v=json.loads(self.run(["volume","inspect","--format","{{json .}}",volume]))
        require(v["Driver"]=="local" and v["Scope"]=="local" and not v.get("Options")
                and (v.get("Labels") or {}).get("com.chezhi.fixture-project")==self.project,"db_init_volume")
        require(self.run(["ps","-aq","--no-trunc","--filter","volume="+volume])==cid,"db_init_volume_users")
        mounts=data["Mounts"]
        require(len(mounts)==4 and any(m["Type"]=="volume" and m["Name"]==volume
                    and m["Destination"]=="/var/lib/postgresql" and m["RW"] for m in mounts),"db_init_volume_mount")
        for name in ("cluster-admin-password","pg-password","runtime-password"):
            require(any(m["Type"]=="bind" and m["Source"]==str(self.root/name)
                        and m["Destination"]=="/run/"+name and not m["RW"] for m in mounts),
                    "db_init_credential_mount")
        net=json.loads(self.run(["network","inspect","--format","{{json .}}",self.project+"-net"]))
        require(net["Internal"] is True and net["Driver"]=="bridge"
                and set((net.get("Containers") or {}).keys())=={cid},"db_init_network")
        return cid

    def command(self,action,step):
        env=dict(self.env,**{k:os.environ[k] for k in ("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_RUN_ID",
                                                       "GITHUB_RUN_ATTEMPT","RUNNER_TEMP")})
        env["DOCKER_HOST"]="unix:///var/run/docker.sock"
        try:
            p=subprocess.run(["/bin/bash",str(HERE/"test-v12-db-init.sh"),str(self.root),self.project,
                              action,step,self.public],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,timeout=120,check=True,cwd=HERE.parent.parent)
            require(len(p.stdout)<=16384,"db_init_output_limit")
            return p.stdout.decode("utf-8").strip()
        except (OSError,subprocess.SubprocessError,UnicodeError):
            raise Hold("db_init_step_"+step) from None

    def check_identity(self):
        require(self.inventory()==self.pg_id and self.command("observe","physical")==self.physical,
                "db_init_identity_changed")

    def apply(self,step,binding):
        require(binding==self.binding,"db_init_binding")
        self.check_identity()
        self.command("apply",step)

    def observe(self,step,binding):
        require(binding==self.binding,"db_init_binding")
        self.check_identity()
        value=self.command("observe",step)
        if step in ("register_signer","migrate_recovery","verify_database"):
            require(re.fullmatch(r"[0-9a-f]{64}",value),"db_init_observation")
        else:
            require(value=="verified","db_init_observation")
        return digest([binding,step,value])


def main(root,resume=False):
    adapter=Bootstrap(root)
    directory=root/"db-init-controller"
    if not resume:
        directory.mkdir(mode=0o700)
    with locked(str(directory)) as journal:
        if resume:
            current=journal.read()
            require(current is not None and current["operation"]==OP and current["phase"]=="pending"
                    and len(current["receipts"])==6,"db_init_pending_signer")
            adapter.binding=(current["transaction_id"],*adapter.binding[1:])
            binding=adapter.binding
            journal.bound(*binding)
            def reject(*_):
                raise AssertionError("database initialization replayed")
            try:
                journal.advance(*binding,reject,reject)
            except Hold as exc:
                require(str(exc)=="journal_pending_requires_reconciliation","db_init_replay_denial")
            else:
                raise Hold("db_init_replay_allowed")
            journal.reconcile(*binding,adapter.observe)
        else:
            binding=adapter.binding
            journal.begin(*binding,OP)
            def lost_ack(step,context):
                adapter.apply(step,context)
                if step=="register_signer":
                    raise InterruptedError("fixture lost signing registration acknowledgement")
            try:
                while journal.read()["phase"]!="committed":
                    journal.advance(*binding,lost_ack,adapter.observe)
            except InterruptedError:
                require(journal.read()["phase"]=="pending" and len(journal.read()["receipts"])==6,
                        "db_init_pending_missing")
            else:
                raise Hold("db_init_interrupt_missing")
        if resume:
            while journal.read()["phase"]!="committed":
                journal.advance(*binding,adapter.apply,adapter.observe)
            record=journal.read()
            require(len(record["receipts"])==len(PLANS[OP]),"db_init_incomplete")
            require(adapter.observe("register_signer",binding)==record["receipts"][6]["evidence_sha256"],
                    "db_init_signer_changed")
            # Compare the exact final observation to committed evidence before
            # handing the trusted baseline to the pre-provisioned installer.
            value=adapter.command("observe","verify_database")
            require(digest([binding,"verify_database",value])==record["receipts"][-1]["evidence_sha256"],
                    "db_init_final_evidence_changed")
            with (root/"expected-db-identity").open("x") as out:
                out.write(value+"\n")
                out.flush()
                os.fsync(out.fileno())
            print("compose_fresh_database_cold_signer_reconcile PASS",flush=True)
    if not resume:
        subprocess.run([sys.executable,str(Path(__file__).resolve()),"--resume",str(root)],
                       check=True,timeout=300,stdin=subprocess.DEVNULL)
        with locked(str(directory)) as journal:
            require(journal.read()["phase"]=="committed","db_init_commit_missing")
        print("compose_fresh_database_initialization_transaction PASS",flush=True)


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--resume":
            main(Path(sys.argv[2]),True)
        else:
            require(len(sys.argv)==2,"db_init_fixture_root")
            main(Path(sys.argv[1]))
    except (Hold,OSError,TypeError,KeyError,ValueError,subprocess.SubprocessError) as exc:
        message=str(exc)
        print("compose_fresh_database_initialization HOLD "+
              (message if isinstance(exc,Hold) and re.fullmatch(r"[a-z_]+",message) else "invalid_or_io"),file=sys.stderr)
        raise SystemExit(1)
