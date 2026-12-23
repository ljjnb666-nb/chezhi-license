"""Pre-provisioned cloud install adapter. No production CLI or database creation.

An independently reviewed caller must verify host, signed release and manifest,
exclusive writer fencing, the pre-provisioned DB and retained keys. A verified
offline pre-provisioned baseline is mandatory before starting PostgreSQL.
"""
import hashlib
import json
from pathlib import Path
import subprocess

import compose_plan as plan
import database_identity as db
import deployment_txn as txn
import release_trust as trust
import runtime_adoption as adoption
from compose_plan import require

OP="install_preprovisioned"
ROLES=adoption.ROLES
STAGES=((),ROLES[:1],ROLES[:1],ROLES[:2],ROLES[:2],ROLES,ROLES)
CREATE={"create_database":ROLES[:1],"create_origin":ROLES[1:2],"create_gateways":ROLES[2:]}
COMPOSE_FILES=("compose.runtime-candidate.yml","compose.admin-candidate.yml")


def boundary(count):
    require(type(count) is int and 0<=count<=len(STAGES),"cloud_install_boundary")
    return STAGES[count-1] if count else ()


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def compose_environment(manifest):
    return {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C",
            "CHEZHI_PG_VOLUME":manifest["pg_volume"],
            "CHEZHI_PG_IMAGE":manifest["images"]["postgres"],
            "CHEZHI_ORIGIN_IMAGE":manifest["images"]["origin"],
            "CHEZHI_LICENSE_GATEWAY_IMAGE":manifest["images"]["license_gateway"],
            "CHEZHI_ADMIN_GATEWAY_IMAGE":manifest["images"]["admin_gateway"],
            "CHEZHI_LICENSE_HOST":manifest["hosts"]["license"],
            "CHEZHI_ADMIN_HOST":manifest["hosts"]["admin"],
            "CHEZHI_ORIGIN_INPUTS":manifest["inputs"]["origin"],
            "CHEZHI_GATEWAY_INPUTS":manifest["inputs"]["license_gateway"],
            "CHEZHI_ADMIN_INPUTS":manifest["inputs"]["admin_gateway"]}


def create_command(root,step):
    require(step in CREATE and root.is_absolute() and root.resolve()==root,"cloud_install_compose_scope")
    return ["docker","--host","unix:///var/run/docker.sock","compose","-p",plan.PROJECT,
            "--env-file","/dev/null","-f",str(root/COMPOSE_FILES[0]),
            "-f",str(root/COMPOSE_FILES[1]),"--profile","runtime","--profile","admin",
            "up","-d","--no-deps","--no-build","--pull","never","--no-recreate",
            "--wait","--wait-timeout","90",*CREATE[step]]


def run_create(root,step,manifest,release):
    for name in COMPOSE_FILES:
        require(trust.sha(trust.read_regular(root/name,1<<20))==
                release["files"]["migration/linux/"+name],"cloud_install_compose_digest")
    try:
        result=subprocess.run(create_command(root,step),env=compose_environment(manifest),
                              cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,timeout=120,check=False)
    except (OSError,subprocess.SubprocessError):
        return False
    return result.returncode==0


class CloudInstall:
    def __init__(self,manifest,release,binding,db_digest,bundle_root,command,*,
                 trust_check,fence_check,preprovisioned_check,gateway_check):
        self.manifest=plan.validate(json.dumps(manifest))
        require(isinstance(binding,tuple) and len(binding)==3 and
                txn.match(plan.IDENTITY,binding[0]) and binding[1]==manifest["deployment_id"]
                and txn.match(plan.HEX,binding[2]) and txn.match(plan.HEX,db_digest),
                "cloud_install_binding")
        self.binding=binding
        self.release=release
        self.db_digest=db_digest
        self.root=Path(bundle_root)/"migration/linux"
        require(self.root.is_absolute() and self.root.resolve()==self.root,"cloud_install_bundle_root")
        self.command=command
        self.trust_check=trust_check
        self.fence_check=fence_check
        self.preprovisioned_check=preprovisioned_check
        self.gateway_check=gateway_check
        self.pinned={}

    def fence(self):
        require(self.fence_check() is True,"cloud_install_external_fence")

    def stage(self,roles):
        m=self.manifest
        require(plan.volume_confirmed(m,self.command),"cloud_install_volume")
        for role,path in m["inputs"].items():
            require(plan.protected_inputs(role,path),"cloud_install_inputs")
        project_args=["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT]
        raw=self.command(project_args)
        require(isinstance(raw,str),"cloud_install_inventory")
        ids=raw.splitlines()
        require(len(ids)==len(roles) and len(set(ids))==len(ids) and
                all(adoption.ID.fullmatch(cid) for cid in ids),"cloud_install_inventory_count")
        found={}
        for cid in ids:
            item=adoption.inspect(self.command,["container","inspect","--format","{{json .}}",cid])
            role=item["Config"]["Labels"]["com.docker.compose.service"]
            require(role in roles and role not in found and item["Id"]==cid,"cloud_install_role")
            found[role]=item
        require(set(found)==set(roles),"cloud_install_roles")
        observed={role:item["Id"] for role,item in found.items()}
        require(all(observed.get(role)==cid for role,cid in self.pinned.items()),"cloud_install_container_replaced")
        expected={observed["postgres"]} if roles else set()
        require(plan.volume_users(m["pg_volume"],self.command)==expected,"cloud_install_volume_users")
        if roles:
            network=adoption.inspect(self.command,["network","inspect","--format","{{json .}}",plan.PROJECT+"_private"])
            images={role:self.release["images"][role.replace("-","_")]["image_id"] for role in ROLES}
            paths={role:m["inputs"][role.replace("-","_")] for role in ROLES[1:]}
            adoption.verify_inventory(plan.PROJECT,m["pg_volume"],paths,m["hosts"],images,found,network,
                                      install_prefix=roles)
        else:
            require(self.command(["network","ls","-q","--filter","name=^"+plan.PROJECT+"_private$"])=="",
                    "cloud_install_existing_network")
        require(self.command(project_args)==raw and plan.volume_users(m["pg_volume"],self.command)==expected,
                "cloud_install_inventory_changed")
        return observed

    def verify_health(self,observed):
        if "postgres" in observed:
            raw=self.command(["exec",observed["postgres"],"psql","-X","-w","-U","chezhi_migrator",
                              "-d","chezhi","-v","ON_ERROR_STOP=1","-Atqc",db.QUERY])
            db.verify(raw,self.db_digest)
        if "origin" in observed:
            cid=observed["origin"]
            require(self.command(["exec",cid,"/chezhi-server","health-probe"]) is not None and
                    self.command(["exec",cid,"/chezhi-server","db-check","--runtime"]) is not None,
                    "cloud_install_origin_health")
        if set(observed)==set(ROLES):
            require(self.gateway_check(observed.copy()) is True,"cloud_install_gateway_health")

    def receipt(self,step,observed):
        return digest([self.binding,step,observed,self.db_digest])

    def verify_release(self):
        trust.verify_local(self.release,self.manifest,self.command)

    def create(self,step):
        return run_create(self.root,step,self.manifest,self.release)

    def check_context(self,permit,record):
        require(permit["operation"]==OP and permit["database_sha256"]==self.db_digest and
                tuple(permit[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding,
                "cloud_install_permit")
        require(self.trust_check(permit) is True,"cloud_install_trust")
        self.verify_release()
        self.fence()
        count=0
        if record is not None:
            require(record["operation"]==OP and
                    tuple(record[k] for k in ("transaction_id","deployment_id","manifest_sha256"))==self.binding,
                    "cloud_install_record")
            count=len(record["receipts"])+(record["phase"]=="pending")
        roles=boundary(count)
        observed=self.stage(roles)
        if record is not None:
            for i,item in enumerate(record["receipts"]):
                require(item["step"]==txn.PLANS[OP][i] and
                        item["evidence_sha256"]==self.receipt(item["step"],
                            {role:observed[role] for role in boundary(i+1)}),
                        "cloud_install_receipt_changed")
        if not roles:
            require(self.preprovisioned_check() is True,"cloud_install_preprovisioned_hold")
        self.verify_health(observed)
        self.pinned.update(observed)

    def index(self,step,binding):
        require(binding==self.binding and step in txn.PLANS[OP],"cloud_install_step")
        return txn.PLANS[OP].index(step)

    def apply(self,step,binding):
        i=self.index(step,binding)
        self.fence()
        self.verify_release()
        observed=self.stage(boundary(i))
        self.verify_health(observed)
        if step not in CREATE:
            return
        if not observed:
            require(self.preprovisioned_check() is True,"cloud_install_preprovisioned_hold")
        self.fence()
        require(self.stage(boundary(i))==observed,"cloud_install_inventory_changed")
        require(self.create(step),"cloud_install_effect_unconfirmed")

    def observe(self,step,binding):
        i=self.index(step,binding)
        self.fence()
        observed=self.stage(boundary(i+1))
        if not observed:
            require(self.preprovisioned_check() is True,"cloud_install_preprovisioned_hold")
        self.verify_health(observed)
        self.pinned.update(observed)
        return self.receipt(step,observed)
