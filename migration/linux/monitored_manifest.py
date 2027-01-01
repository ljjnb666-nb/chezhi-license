"""Reviewed monitored-manifest v1, distinct from the frozen V2 deployment.

Fresh-install and separately scoped upgrade-target configuration; no mutation.
The envelope digest, NOT the nested V2 digest, must be the transaction's
manifest_sha256. No self-referential digest is embedded in the envelope.
"""
import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat

import cloud_monitoring_contract as monitoring
import private_deployment_contract as v
import private_runtime_adoption as adoption
import release_trust as trust
import operation_authorization as authorization
from compose_plan import require, exact_keys, HEX, IDENTITY

SCHEMA="chezhi.compose.monitored-manifest.v1"
SCOPE="fresh_install_only"
UPGRADE_SCOPE="upgrade_target_only"
FIELDS=("schema","scope","base_manifest","node_id","host_sha256","release_sha256")
OVERLAY="migration/linux/compose.cloud-monitoring-candidate.yml"
RELEASE_ROOT="/var/lib/chezhi-cloud/releases"
RELEASE_MODES=("readonly","drafts")
RELEASE_ENV="CHEZHI_RELEASE_STORAGE"

def release_mounts(mode):
    kinds={"inputs":True,"drafts":False} if mode=="drafts" else {"inputs":True} if mode=="readonly" else {}
    return {"/release-"+kind:(RELEASE_ROOT+"/"+kind,ro) for kind,ro in kinds.items()}

def release_overlay(mode):
    require(mode in RELEASE_MODES,"monitored_release_storage_mode")
    return "migration/linux/compose.release-"+mode+"-candidate.yml"

def nonzero(pattern,value):
    return trust.match(pattern,value) and value!="0"*len(value)

def validate(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=32768,"monitored_manifest_size")
    data=v.parse(raw)
    optional=("release_storage",) if isinstance(data,dict) and "release_storage" in data else ()
    require(isinstance(data,dict) and data.get("schema")==SCHEMA and
            ((data.get("scope")==SCOPE and exact_keys(data,FIELDS+optional)) or
             (data.get("scope")==UPGRADE_SCOPE and exact_keys(data,FIELDS+optional+("previous_manifest_sha256",))
              and nonzero(HEX,data["previous_manifest_sha256"]))),
            "monitored_manifest_schema")
    require(nonzero(IDENTITY,data["node_id"]) and all(nonzero(HEX,data[k]) for k in
            ("host_sha256","release_sha256")),"monitored_manifest_binding")
    require(not optional or data["release_storage"] in RELEASE_MODES,"monitored_release_storage_mode")
    m=v.validate_manifest(json.dumps(data["base_manifest"]))
    require(m==data["base_manifest"] and nonzero(IDENTITY,m["deployment_id"]),
            "monitored_manifest_base")
    # The resource writer, origin, gateway, broker and admin identities are
    # reserved. Do not share a primary UID or GID with the SSH peer.
    require(all(m["private_admin"][k]<65530 for k in ("peer_uid","peer_gid")),
            "monitored_manifest_reserved_peer")
    for path in m["inputs"].values():
        require(not any(path==d or path.startswith(d+"/") or d.startswith(path+"/")
                        for d in monitoring.DIRECTORIES+((RELEASE_ROOT,) if optional else ())),"monitored_manifest_input_overlap")
    return data

@dataclass(frozen=True)
class ReviewedProfile:
    # Internal reviewed data; not a bearer authorization. Reverify actual
    # signatures, custody and live trust in a mutating integration.
    raw: bytes
    release_raw: bytes

    @property
    def data(self):
        return validate(self.raw)

    @property
    def manifest_sha256(self):
        return trust.sha(self.raw)

    @property
    def base(self):
        return self.data["base_manifest"]

    @property
    def images(self):
        r=v.parse(self.release_raw)
        return {role:r["images"][role.replace("-","_")]["image_id"] for role in adoption.ROLES}

    def overlays(self):
        mode=self.data.get("release_storage")
        return (OVERLAY,release_overlay(mode)) if mode else (OVERLAY,)

    def environment(self):
        m=self.base
        env=dict(v.compose_environment(m),**monitoring.expected_env(
            self.data["node_id"],m["deployment_id"],self.manifest_sha256))
        if mode:=self.data.get("release_storage"):
            env[RELEASE_ENV]=mode
        return env

def verify(raw,signature,key,review_pin,*,expected_digest,expected_host,expected_release,
           release_raw,release_signature,publisher_key,publisher_pin,commit,minimum_sequence,root,
           operator_pin,custody_pin):
    require(all(nonzero(HEX,x) for x in (review_pin,publisher_pin,operator_pin,custody_pin,
                                        expected_digest,expected_host,expected_release))
            and len({review_pin,publisher_pin,operator_pin,custody_pin})==4,
            "monitored_manifest_independent_pins")
    require(isinstance(raw,bytes) and len(raw)<=32768 and trust.sha(raw)==expected_digest
            and isinstance(release_raw,bytes) and len(release_raw)<=32768
            and trust.sha(release_raw)==expected_release,"monitored_manifest_digest")
    trust.verify_signature(raw,signature,key,review_pin)
    data=validate(raw)
    require(data["host_sha256"]==expected_host and data["release_sha256"]==expected_release,
            "monitored_manifest_host_release")
    release=v.verify_bundle(release_raw,release_signature,publisher_key,publisher_pin,commit,minimum_sequence,root)
    profile=ReviewedProfile(raw,release_raw)
    require(set(profile.overlays())<=release["files"].keys() and all(data["base_manifest"]["images"][role]==
            release["images"][role]["reference"] for role in v.SERVICES),"monitored_manifest_release_images")
    return profile

def install_context(profile,expected):
    """Require an exact existing operation permit context, not an approval."""
    d=profile.data
    require(d["scope"]==SCOPE and exact_keys(expected,authorization.CONTEXT) and expected["operation"]=="install_preprovisioned"
            and expected["previous_transaction_id"] is None
            and nonzero(IDENTITY,expected["transaction_id"])
            and nonzero(HEX,expected["database_sha256"])
            and expected["manifest_sha256"]==profile.manifest_sha256
            and expected["host_sha256"]==d["host_sha256"]
            and expected["release_sha256"]==d["release_sha256"]
            and expected["deployment_id"]==profile.base["deployment_id"],"monitored_manifest_install_context")
    return profile.base

def verify_rendered(profile,base,rendered):
    mode=profile.data.get("release_storage")
    if mode:
        mounts=release_mounts(mode)
        expected=copy.deepcopy(base)
        origin=expected["services"]["origin"]
        require(RELEASE_ENV not in origin["environment"] and
                not set(mounts)&{v["target"] for v in origin["volumes"]},"monitored_release_base")
        origin["environment"][RELEASE_ENV]=mode
        for target,(source,ro) in mounts.items():
            origin["volumes"].append(dict(type="bind",source=source,target=target,read_only=ro,
                bind=dict(create_host_path=False,propagation="rprivate")))
        base=expected
        rendered=copy.deepcopy(rendered)
        for mount in rendered["services"]["origin"]["volumes"]:
            if mount.get("target") in mounts:
                mount.setdefault("read_only",False)
                mount.get("bind",{}).setdefault("create_host_path",False)
        # Overlay order is immaterial by destination; all attributes remain exact.
        by_target=lambda mount:mount["target"]
        base["services"]["origin"]["volumes"].sort(key=by_target)
        actual=rendered["services"]["origin"]["volumes"]
        release_targets={v["target"] for v in base["services"]["origin"]["volumes"]}
        actual[:]=sorted((v for v in actual if v["target"] in release_targets),key=by_target)+[
            v for v in actual if v["target"] not in release_targets]
    return monitoring.verify_overlay(base,rendered,profile.data["node_id"],
                                    profile.base["deployment_id"],profile.manifest_sha256)

def verify_directories():
    """Read-only preflight for fixed host paths, no repair/chown."""
    root=Path("/run")
    info=root.lstat()
    require(root.resolve()==root and stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
            and not info.st_mode&0o022,"monitored_manifest_run_root")
    for path,owner in zip(monitoring.DIRECTORIES,(65530,0,0)):
        p=Path(path)
        info=p.lstat()
        require(p.resolve()==p and stat.S_ISDIR(info.st_mode) and info.st_uid==owner
                and info.st_gid==65532 and stat.S_IMODE(info.st_mode)==0o750,
                "monitored_manifest_directory")
    return True

def verify_release_directories(profile):
    mounts=release_mounts(profile.data.get("release_storage"))
    if not mounts:
        return True
    root=Path(RELEASE_ROOT)
    for path in (root,*root.parents):
        info=path.lstat()
        require(path.resolve()==path and stat.S_ISDIR(info.st_mode)
                and info.st_uid==info.st_gid==0 and not info.st_mode&0o022
                and info.st_mode&0o001,"monitored_release_parent")
    for source,_ in mounts.values():
        path=Path(source)
        info=path.lstat()
        require(path.resolve()==path and stat.S_ISDIR(info.st_mode)
                and info.st_uid==info.st_gid==65532 and stat.S_IMODE(info.st_mode)==0o700,
                "monitored_release_directory")
    return True

def _project_origin(profile,containers):
    # Internal projection only, after validating all added mounts and pins.
    projected=copy.deepcopy(containers)
    origin=projected["origin"]
    host=origin["HostConfig"]
    require(not any(host.get(k) for k in ("GroupAdd","Tmpfs","Binds","VolumesFrom"))
            and host.get("UsernsMode") in ("",None),"monitored_inventory_host_boundary")
    mode=profile.data.get("release_storage")
    extras={d:(d,True) for d in monitoring.DIRECTORIES}|release_mounts(mode)
    mounts=origin["Mounts"]
    require(isinstance(mounts,list) and len(mounts)==len(extras)+1,"monitored_inventory_mount_count")
    observed={}
    retained=[]
    for mount in mounts:
        target=mount["Destination"]
        if target in extras:
            source,ro=extras[target]
            require(target not in observed and mount["Type"]=="bind" and mount["Source"]==source
                    and mount["RW"] is (not ro) and mount.get("Propagation")=="rprivate",
                    "monitored_inventory_mount")
            observed[target]=mount
        else:
            retained.append(mount)
    require(set(observed)==set(extras) and len(retained)==1,
            "monitored_inventory_exact_mounts")
    # Docker's requested mount configuration is checked separately from
    # realized Mounts. No hidden bind source or auto-created host path.
    requested=host.get("Mounts")
    require(isinstance(requested,list) and len(requested)==len(extras)+1,"monitored_inventory_requested_mounts")
    targets={m["Destination"]:m["Source"] for m in mounts}
    seen=set()
    for m in requested:
        target=m.get("Target")
        opts=m.get("BindOptions") or {}
        require(target in targets and target not in seen and m.get("Type")=="bind"
                and m.get("Source")==targets[target] and m.get("ReadOnly",False) is extras.get(target,("",True))[1]
                and opts.get("CreateMountpoint",False) is False
                and opts.get("Propagation","rprivate")=="rprivate",
                "monitored_inventory_requested_mount")
        seen.add(target)
    pins=monitoring.expected_env(profile.data["node_id"],profile.base["deployment_id"],profile.manifest_sha256)
    if mode:
        pins[RELEASE_ENV]=mode
    actual=adoption.a.environment(origin["Config"]["Env"])
    require(all(actual.get(k)==value for k,value in pins.items()),"monitored_inventory_env")
    origin["Config"]["Env"]=[item for item in origin["Config"]["Env"] if item.split("=",1)[0] not in pins]
    origin["Mounts"]=retained
    return projected

def verify_inventory(profile,containers,network,*,allow_partial=False,allow_upgrade_created=False):
    require(type(allow_partial) is bool and type(allow_upgrade_created) is bool and
            (not allow_upgrade_created or allow_partial and profile.data["scope"]==UPGRADE_SCOPE)
            and set(containers)==set(adoption.ROLES),"monitored_inventory_roles")
    verify_release_directories(profile)
    projected=_project_origin(profile,containers)
    return dict(adoption.verify_inventory(profile.base,profile.images,projected,network,allow_partial=allow_partial,allow_upgrade_created=allow_upgrade_created),
                monitored_manifest_sha256=profile.manifest_sha256,
                deployment_authorized=False,production_ready=False)

def verify_install_inventory(profile,roles,containers,network):
    """Exact running install prefix, or full five-role runtime inventory.

    Empty-network observation and foreign PG volume users must separately
    be checked by the reviewed host adapter at every observation.
    """
    require(roles in ((),adoption.ROLES[:1],adoption.ROLES[:2],adoption.ROLES)
            and set(containers)==set(roles),"monitored_install_prefix")
    verify_release_directories(profile)
    if not roles:
        require(network is None,"monitored_install_empty_network")
    elif roles==adoption.ROLES:
        require(verify_inventory(profile,containers,network)["lifecycle"]=="running",
                "monitored_install_running")
    else:
        a=adoption.a
        base=profile.base
        projected=_project_origin(profile,containers) if "origin" in roles else containers
        a._verify_inventory(base["project"],base["pg_volume"],
            {r:base["inputs"][r.replace("-","_")] for r in a.UIDS},base["hosts"],
            {r:profile.images[r] for r in a.ROLES},projected,network,
            install_prefix=roles,private_admin=True)
    require(all(containers[r]["State"]["Status"]=="running" for r in roles),
            "monitored_install_states")
    return {"container_ids":{r:containers[r]["Id"] for r in roles},
            "image_ids":{r:containers[r]["Image"] for r in roles},
            "states":{r:"running" for r in roles}}
