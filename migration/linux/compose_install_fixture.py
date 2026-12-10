#!/usr/bin/env python3
"""Hosted CI: install Compose on the explicitly initialized synthetic PG18 volume.

No production installer, database initialization, deletion, registry pull,
secret generation or automatic recovery of uncertain partial installation.
"""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

import database_identity as db
import runtime_adoption as adoption
from compose_plan import Hold, require
from compose_lifecycle_fixture import Fixture, SERVICES, fixture_scope, digest, verified_db_baseline
from deployment_txn import locked, PLANS
from controller_executor import drive


INSTALL_OP="install_preprovisioned"
STEP_ROLES={
    "verify_empty_project":(),
    "create_database":("postgres",),
    "verify_database":("postgres",),
    "create_origin":("postgres","origin"),
    "verify_origin":("postgres","origin"),
    "create_gateways":SERVICES,
    "verify_gateways":SERVICES,
}


def resume_roles(record):
    """For pending intent, demand the postcondition; never retry creation."""
    require(record["operation"]==INSTALL_OP,"install_resume_operation")
    steps=PLANS[INSTALL_OP]
    count=len(record["receipts"])+(record["phase"]=="pending")
    return STEP_ROLES[steps[count-1]] if count else ()


def verify_receipts(record, observed, trusted_db_digest):
    """Rebind previously acknowledged IDs to current inventory after process loss."""
    require(set(observed)==set(resume_roles(record))
            and all(isinstance(cid,str) and adoption.ID.fullmatch(cid) for cid in observed.values())
            and len(set(observed.values()))==len(observed),"install_resume_inventory")
    binding=tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    pinned={}
    for receipt in record["receipts"]:
        step=receipt["step"]
        prefix={role:observed[role] for role in STEP_ROLES[step]}
        require(digest([binding,step,prefix,trusted_db_digest])==receipt["evidence_sha256"],
                "install_resume_receipt_changed")
        pinned.update(prefix)
    return pinned


class Install(Fixture):
    def __init__(self, root):
        # Reuse the reviewed command runner, scope and fixed compose files,
        # but do not require the four containers to exist yet.
        self.root=root
        self.project=fixture_scope(root,os.environ)
        self.env={"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C"}
        for name in ("CHEZHI_PG_VOLUME","CHEZHI_LICENSE_HOST","CHEZHI_ADMIN_HOST",
                     "CHEZHI_ORIGIN_INPUTS","CHEZHI_GATEWAY_INPUTS","CHEZHI_ADMIN_INPUTS",
                     "CHEZHI_ORIGIN_IMAGE","CHEZHI_LICENSE_GATEWAY_IMAGE",
                     "CHEZHI_ADMIN_GATEWAY_IMAGE","CHEZHI_PG_IMAGE"):
            self.env[name]=os.environ[name]
        here=Path(__file__).resolve().parent
        self.compose=["compose","-p",self.project,"--env-file","/dev/null",
                      "-f",str(here/"compose.runtime-candidate.yml"),
                      "-f",str(here/"compose.admin-candidate.yml"),"--profile","runtime","--profile","admin"]
        self.image_ids={role:self.run(["image","inspect","--format","{{.Id}}",self.env[key]])
                        for role,key in zip(SERVICES,("CHEZHI_PG_IMAGE","CHEZHI_ORIGIN_IMAGE",
                                                   "CHEZHI_LICENSE_GATEWAY_IMAGE","CHEZHI_ADMIN_GATEWAY_IMAGE"))}
        require(all(adoption.IMAGE_ID.fullmatch(x) for x in self.image_ids.values()),"install_image_identity")
        self.trusted_db_digest=verified_db_baseline(root,self.project)
        require(re.fullmatch(r"[0-9a-f]{64}",self.trusted_db_digest),"install_db_baseline")
        self.pinned_ids={}
        self.binding=(secrets.token_hex(16),digest(self.project)[:32],
                      digest([self.project,self.image_ids,self.trusted_db_digest,self.env["CHEZHI_PG_VOLUME"]]))

    def stage(self, roles):
        """Exact current project and attached volume inventory, not an effect."""
        volume=self.env["CHEZHI_PG_VOLUME"]
        v=json.loads(self.run(["volume","inspect","--format","{{json .}}",volume]))
        require(v["Name"]==volume and v["Driver"]=="local" and v["Scope"]=="local"
                and not v.get("Options") and (v.get("Labels") or {}).get("com.chezhi.fixture-project")==self.project,
                "install_volume_identity")
        ids=self.run(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+self.project]).splitlines()
        require(len(ids)==len(roles) and len(set(ids))==len(ids)
                and all(adoption.ID.fullmatch(cid) for cid in ids),"install_stage_count")
        found={}
        for cid in ids:
            item=json.loads(self.run(["container","inspect","--format","{{json .}}",cid]))
            labels=item["Config"]["Labels"]
            role=labels["com.docker.compose.service"]
            host=item["HostConfig"]
            require(role in roles and role not in found and labels["com.docker.compose.project"]==self.project
                    and labels["com.docker.compose.oneoff"].lower()=="false" and item["Id"]==cid
                    and item["Image"]==self.image_ids[role] and item["State"]["Status"]=="running"
                    and not item["State"].get("OOMKilled") and not host.get("PortBindings")
                    and not host.get("Privileged"),"install_stage_container")
            require(len(item["Mounts"])==1,"install_stage_mount_count")
            mount=item["Mounts"][0]
            if role=="postgres":
                require(host["NetworkMode"]==self.project+"_private" and mount["Type"]=="volume"
                        and mount["Name"]==volume and mount["Destination"]=="/var/lib/postgresql" and mount["RW"],
                        "install_stage_pg_mount")
            else:
                key={"origin":"CHEZHI_ORIGIN_INPUTS","license-gateway":"CHEZHI_GATEWAY_INPUTS",
                     "admin-gateway":"CHEZHI_ADMIN_INPUTS"}[role]
                require(mount["Type"]=="bind" and mount["Source"]==self.env[key]
                        and mount["Destination"]==adoption.TARGET[role] and not mount["RW"]
                        and host["ReadonlyRootfs"] and item["Config"]["User"]==adoption.UIDS[role],
                        "install_stage_app_mount")
            require(role not in self.pinned_ids or self.pinned_ids[role]==cid,"install_container_replaced")
            found[role]=item
        require(set(self.pinned_ids).issubset(found),"install_pinned_container_missing")
        expected_volume_users={found["postgres"]["Id"]} if "postgres" in found else set()
        actual_volume_users=set(self.run(["ps","-aq","--no-trunc","--filter","volume="+volume]).splitlines())
        require(actual_volume_users==expected_volume_users,"install_foreign_volume_user")
        if found:
            pg=found["postgres"]["Id"]
            net=json.loads(self.run(["network","inspect","--format","{{json .}}",self.project+"_private"]))
            require(net["Internal"] is True and net["Driver"]=="bridge"
                    and net["Labels"]["com.docker.compose.project"]==self.project
                    and set((net.get("Containers") or {}).keys())=={pg},"install_network_identity")
            require(all(item["HostConfig"]["NetworkMode"]=="container:"+pg
                        for role,item in found.items() if role!="postgres"),"install_namespace")
        else:
            require(not self.run(["network","ls","-q","--filter","name=^"+self.project+"_private$"]),
                    "install_existing_network")
        return found

    def database(self, found):
        raw=self.run(["exec",found["postgres"]["Id"],"psql","-X","-w","-U","chezhi_migrator",
                      "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],allow_failure=True)
        return raw is not None and db.verify(raw,self.trusted_db_digest) is not None

    def origin(self,found):
        cid=found["origin"]["Id"]
        return (self.run(["exec",cid,"/chezhi-server","health-probe"],allow_failure=True) is not None
                and self.run(["exec",cid,"/chezhi-server","db-check","--runtime"],allow_failure=True) is not None)

    def full(self):
        found=self.stage(SERVICES)
        fixture=Fixture(self.root)
        paths={"origin":str(self.root/"runtime"),"license-gateway":str(self.root/"gateway"),
               "admin-gateway":str(self.root/"admin")}
        net=json.loads(self.run(["network","inspect","--format","{{json .}}",self.project+"_private"]))
        adoption.verify_inventory(self.project,self.env["CHEZHI_PG_VOLUME"],paths,
                {"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},self.image_ids,found,net)
        require(self.database(found) and self.origin(found),"install_full_database_or_origin")
        require(fixture.eventually(lambda: fixture.gateway_status(False)=="404"
                                         and fixture.gateway_status(True)=="403"),"install_gateway_health")
        return found

    def revalidate(self,record):
        roles=resume_roles(record)
        found=self.stage(roles)
        observed={role:item["Id"] for role,item in found.items()}
        self.pinned_ids.update(verify_receipts(record,observed,self.trusted_db_digest))
        if "postgres" in roles:
            require(self.database(found),"install_resume_database_identity")
        if "origin" in roles:
            require(self.origin(found),"install_resume_origin_health")
        if set(roles)==set(SERVICES):
            self.full()
        return observed

    def apply(self,step,binding):
        require(binding==self.binding,"install_binding")
        stages={"create_database":((),("postgres",)),
                "create_origin":(("postgres",),("origin",)),
                "create_gateways":(("postgres","origin"),("license-gateway","admin-gateway"))}
        if step not in stages:
            require(step in PLANS["install_preprovisioned"],"install_unknown_step")
            return
        before,services=stages[step]
        found=self.stage(before)
        if before:
            require(self.database(found),"install_database_identity")
        if "origin" in before:
            require(self.origin(found),"install_origin_health")
        self.run(self.compose+["up","-d","--no-deps","--no-build","--pull","never",
                               "--wait","--wait-timeout","90",*services],timeout=120)

    def observe(self,step,binding):
        require(binding==self.binding,"install_binding")
        if step=="verify_empty_project":
            found=self.stage(())
        elif step in ("create_database","verify_database"):
            found=self.stage(("postgres",))
            require(self.database(found),"install_db_unverified")
        elif step in ("create_origin","verify_origin"):
            found=self.stage(("postgres","origin"))
            require(self.database(found) and self.origin(found),"install_origin_unverified")
        elif step in ("create_gateways","verify_gateways"):
            found=self.full()
        else:
            raise Hold("install_unknown_observation")
        observed={role:item["Id"] for role,item in found.items()}
        self.pinned_ids.update(observed)
        return digest([binding,step,observed,self.trusted_db_digest])


def main(root):
    installer=Install(root)
    directory=root/"controller"
    directory.mkdir(mode=0o700)
    binding=installer.binding
    with locked(str(directory)) as journal:
        journal.begin(*binding,"install_preprovisioned")
        def lost_ack(step,binding):
            installer.apply(step,binding)
            if step=="create_database":
                raise InterruptedError("fixture lost database creation acknowledgement")
        try:
            drive(journal,binding,INSTALL_OP,apply=lost_ack,observe=installer.observe,
                  validate_context=installer.revalidate)
        except InterruptedError:
            require(journal.read()["phase"]=="pending","install_pending_missing")
        else:
            raise Hold("install_interrupt_missing")
        original=installer.stage(("postgres",))["postgres"]["Id"]
    # An entirely new process reopens the durable state, not an in-memory retry.
    for flag in ("--resume-origin-interrupt","--resume"):
        subprocess.run([sys.executable,str(Path(__file__).resolve()),flag,str(root)],
                       check=True,timeout=300,stdin=subprocess.DEVNULL)
    require(installer.full()["postgres"]["Id"]==original,"install_database_recreated")
    print("compose_preprovisioned_install_pending_reconciliation PASS",flush=True)


def resume(root, interrupt_origin=False):
    installer=Install(root)
    directory=root/"controller"
    with locked(str(directory)) as journal:
        record=journal.read()
        require(record is not None and record["operation"]==INSTALL_OP,
                "install_resume_unexpected_state")
        binding=(record["transaction_id"],*installer.binding[1:])
        installer.binding=binding
        journal.bound(*binding)
        original=installer.revalidate(record).get("postgres")
        if record["phase"]=="pending":
            def reject(*_):
                raise AssertionError("uncertain install replayed")
            try:
                journal.advance(*binding,reject,reject)
            except Hold as exc:
                require(str(exc)=="journal_pending_requires_reconciliation","install_replay_error")
            else:
                raise Hold("install_replay_not_blocked")
        def apply(step, context):
            installer.apply(step,context)
            if interrupt_origin and step=="create_origin":
                raise InterruptedError("fixture lost origin creation acknowledgement")
        try:
            drive(journal,binding,INSTALL_OP,apply=apply,observe=installer.observe,
                  validate_context=installer.revalidate,resume=True)
        except InterruptedError:
            require(interrupt_origin and journal.read()["phase"]=="pending"
                    and PLANS[INSTALL_OP][len(journal.read()["receipts"])]=="create_origin",
                    "install_origin_interrupt_unexpected")
            print("compose_install_origin_interruption PASS",flush=True)
            return
        require(not interrupt_origin,"install_origin_interrupt_missing")
        found=installer.revalidate(journal.read())
        if original is not None:
            require(found["postgres"]==original,"install_database_recreated")
        require(len(journal.read()["receipts"])==len(PLANS[INSTALL_OP]),"install_incomplete")
    print("compose_preprovisioned_install_cold_process_resume PASS",flush=True)


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1] in ("--resume","--resume-origin-interrupt"):
            resume(Path(sys.argv[2]),interrupt_origin=sys.argv[1]=="--resume-origin-interrupt")
        else:
            require(len(sys.argv)==2,"install_fixture_root")
            main(Path(sys.argv[1]))
    except Hold as exc:
        code=str(exc)
        print("compose_install_fixture HOLD "+(code if re.fullmatch(r"[a-z_]+",code) else "unknown"),file=sys.stderr)
        raise SystemExit(1)
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
        print("compose_install_fixture HOLD invalid_inventory_or_io",file=sys.stderr)
        raise SystemExit(1)
