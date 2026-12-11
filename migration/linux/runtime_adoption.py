#!/usr/bin/env python3
"""Read-only structural adoption gate for the reviewed, isolated L2 stack."""
import argparse
import hashlib
import json
import re

import compose_plan as plan
from compose_plan import Hold, require

ROLES=("postgres","origin","license-gateway","admin-gateway")
UIDS={"origin":"65532:65532","license-gateway":"65533:65533","admin-gateway":"65534:65534"}
MIB=1024*1024
MEMORY={"postgres":384,"origin":192,"license-gateway":96,"admin-gateway":128}
TARGET={"origin":"/runtime","license-gateway":"/gateway","admin-gateway":"/admin"}
ID=re.compile(r"[0-9a-f]{64}")
IMAGE_ID=re.compile(r"sha256:[0-9a-f]{64}")


def environment(entries):
    require(isinstance(entries,list),"adoption_environment")
    result={}
    for entry in entries:
        require(isinstance(entry,str) and "=" in entry,"adoption_environment")
        key,value=entry.split("=",1)
        require(key not in result,"adoption_environment_duplicate")
        result[key]=value
    return result


def expected_env(role,hosts):
    if role=="origin":
        return {"CHEZHI_MODE":"server","CHEZHI_LISTEN":"127.0.0.1:18443",
                "CHEZHI_PUBLIC_ORIGIN":"https://127.0.0.1:18443","CHEZHI_DIAGNOSTICS":"127.0.0.1:18444",
                "CHEZHI_DATABASE_URL_FILE":"/runtime/runtime-url","CHEZHI_CSRF_KEY_FILE":"/runtime/csrf-key",
                "CHEZHI_TLS_CERT":"/runtime/tls-cert","CHEZHI_TLS_KEY":"/runtime/tls-key",
                "CHEZHI_SIGNING_KEY_FILE":"/runtime/signing-key","CHEZHI_CARD_RECOVERY":"production",
                "CHEZHI_CARD_RECOVERY_ACTIVE_FILE":"/runtime/recovery/active"}
    if role=="license-gateway":
        return {"CHEZHI_GATEWAY_HOST":hosts["license"],"CHEZHI_GATEWAY_ORIGIN_CA":"/gateway/origin-ca",
                "CHEZHI_GATEWAY_TLS_CERT":"/gateway/tls-cert","CHEZHI_GATEWAY_TLS_KEY":"/gateway/tls-key"}
    return {}


PG_COMMAND=["-c","listen_addresses=127.0.0.1","-c","port=55439","-c","shared_buffers=64MB","-c","max_connections=20"]
PG_ENTRYPOINT=["/bin/sh","-ec", 'test -f "$PGDATA/PG_VERSION" && test "$(cat "$PGDATA/PG_VERSION")" = 18 || { echo \'existing PG18 data required\' >&2; exit 1; }; exec docker-entrypoint.sh postgres "$@"',"--"]
APP_ENTRYPOINT={"origin":["/chezhi-server"],"license-gateway":["/chezhi-license-gateway"],
                "admin-gateway":["/app/chezhi-admin-gateway"]}


def verify_inventory(project,volume,paths,hosts,image_ids,containers,network,*,allow_partial=False,install_prefix=None,allow_upgrade_created=False):
    """Legacy Access-only structural evidence; V2 has a separate entrypoint."""
    return _verify_inventory(project,volume,paths,hosts,image_ids,containers,network,
                             allow_partial=allow_partial,install_prefix=install_prefix,
                             allow_upgrade_created=allow_upgrade_created,private_admin=False)


def _verify_inventory(project,volume,paths,hosts,image_ids,containers,network,*,
                      allow_partial=False,install_prefix=None,allow_upgrade_created=False,private_admin=False):
    require(type(private_admin) is bool, "adoption_admin_mode")
    require(type(allow_upgrade_created) is bool and
            (not allow_upgrade_created or allow_partial and install_prefix is None),
            "adoption_upgrade_observation_scope")
    roles=ROLES if install_prefix is None else install_prefix
    require(roles in (ROLES,ROLES[:1],ROLES[:2]) and
            (install_prefix is None or not allow_partial),"adoption_install_prefix")
    require(set(containers)==set(roles) and set(image_ids)==set(ROLES),"adoption_role_set")
    ids={role:containers[role]["Id"] for role in roles}
    require(len(set(ids.values()))==len(roles) and all(isinstance(v,str) and ID.fullmatch(v) for v in ids.values()),
            "adoption_container_ids")
    require(all(isinstance(v,str) and IMAGE_ID.fullmatch(v) for v in image_ids.values()),"adoption_image_ids")
    require(network["Name"]==project+"_private" and network["Driver"]=="bridge" and network["Internal"] is True
            and network["Labels"]["com.docker.compose.project"]==project
            and set((network.get("Containers") or {}).keys()).issubset({ids["postgres"]}),"adoption_network")
    states={}
    for role in roles:
        data=containers[role]
        cfg,host,state=data["Config"],data["HostConfig"],data["State"]
        labels=cfg["Labels"]
        require(labels["com.docker.compose.project"]==project and labels["com.docker.compose.service"]==role
                and labels["com.docker.compose.oneoff"].lower()=="false","adoption_labels")
        require(data["Image"]==image_ids[role] and not host.get("PortBindings") and not host.get("PublishAllPorts")
                and not host.get("Privileged") and not host.get("CapAdd") and not host.get("Devices")
                and not host.get("DeviceRequests") and host.get("PidMode")!="host" and host.get("IpcMode")!="host"
                and host.get("UTSMode")!="host" and not host.get("Sysctls") and not host.get("VolumesFrom"),
                "adoption_privilege_boundary")
        require(host["Memory"]==MEMORY[role]*MIB and host["PidsLimit"]==(128 if role=="postgres" else 64)
                and host["RestartPolicy"]["Name"]=="no" and host["LogConfig"]["Type"]=="local"
                and host["LogConfig"]["Config"]=={"max-size":"10m","max-file":"3"},"adoption_resource_contract")
        require(len(data["Mounts"])==1,"adoption_mount_count")
        mount=data["Mounts"][0]
        env=environment(cfg["Env"])
        require({k:v for k,v in env.items() if k.startswith("CHEZHI_")}==expected_env(role,hosts),
                "adoption_service_environment")
        if role=="postgres":
            require(host["NetworkMode"]==project+"_private" and mount["Type"]=="volume"
                    and mount["Name"]==volume and mount["Destination"]=="/var/lib/postgresql" and mount["RW"] is True,
                    "adoption_pg_mount")
            require(cfg["Entrypoint"]==PG_ENTRYPOINT and cfg["Cmd"]==PG_COMMAND
                    and env.get("PGDATA")=="/var/lib/postgresql/18/docker" and env.get("PGPORT")=="55439"
                    and not any(k in env for k in ("POSTGRES_PASSWORD","POSTGRES_PASSWORD_FILE","POSTGRES_HOST_AUTH_METHOD","PGOPTIONS")),
                    "adoption_pg_command")
        else:
            require(host["NetworkMode"]=="container:"+ids["postgres"] and cfg["User"]==UIDS[role]
                    and host["ReadonlyRootfs"] is True and set(host.get("CapDrop") or [])=={"ALL"}
                    and set(host.get("SecurityOpt") or [])=={"no-new-privileges:true"}
                    and mount["Type"]=="bind" and mount["Source"]==paths[role]
                    and mount["Destination"]==TARGET[role] and mount["RW"] is False,
                    "adoption_service_mount")
            require(cfg["Entrypoint"]==APP_ENTRYPOINT[role],"adoption_entrypoint")
            cmd=["-edge-host",hosts["admin"],"-access-config","/admin/access.conf","-origin-ca","/admin/origin-ca",
                 "-cert","/admin/tls-cert","-key","/admin/tls-key"] if role=="admin-gateway" else []
            if role=="admin-gateway" and private_admin:
                cmd=["-edge-host",hosts["admin"],"-private-client-ca","/admin/client-ca",
                     "-private-client-pin","/admin/client-pin","-origin-ca","/admin/origin-ca",
                     "-cert","/admin/tls-cert","-key","/admin/tls-key"]
            require((cfg.get("Cmd") or [])==cmd,"adoption_service_command")
        created=(allow_upgrade_created and role!="postgres" and state["Status"]=="created"
                 and state.get("StartedAt")=="0001-01-01T00:00:00Z"
                 and state.get("Running") is False)
        require((state["Status"] in ("running","exited") or created) and not state.get("OOMKilled")
                and not state.get("Restarting") and not state.get("Dead"),"adoption_container_state")
        states[role]=state["Status"]
    if install_prefix is not None:
        require(all(state=="running" for state in states.values()) and
                set((network.get("Containers") or {}).keys())=={ids["postgres"]},"adoption_install_not_running")
    uniform=len(set(states.values()))==1
    require(uniform or allow_partial,"adoption_partial_stack")
    result={"state":"structure_verified","lifecycle":states["postgres"] if uniform else "partial",
            "container_ids":ids}
    if allow_partial:
        result["states"]=states
    return result


def inspect(command,args):
    data=plan.parse_inventory(command(args))
    require(data is not None,"adoption_inspection_unavailable")
    return data


def collect(manifest,command,*,allow_partial=False,allow_upgrade_created=False):
    project=manifest["project"]
    require(plan.volume_confirmed(manifest,command),"adoption_volume_identity")
    images={}
    for role in ROLES:
        reference=manifest["images"][role.replace("-","_")]
        require(plan.image_confirmed(reference,command),"adoption_image_reference")
        images[role]=command(["image","inspect","--format","{{.Id}}",reference])
    raw=command(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+project])
    require(isinstance(raw,str),"adoption_project_inventory")
    ids=raw.splitlines()
    require(len(ids)==4 and all(ID.fullmatch(i) for i in ids),"adoption_container_count")
    containers={}
    for cid in ids:
        item=inspect(command,["container","inspect","--format","{{json .}}",cid])
        role=item["Config"]["Labels"]["com.docker.compose.service"]
        require(role in ROLES and role not in containers and item["Id"]==cid,"adoption_container_label")
        containers[role]=item
    network=inspect(command,["network","inspect","--format","{{json .}}",project+"_private"])
    paths={role:manifest["inputs"][role.replace("-","_")] for role in UIDS}
    for role in UIDS:
        require(plan.protected_inputs(role.replace("-","_"),paths[role]),"adoption_input_contract")
    result=verify_inventory(project,manifest["pg_volume"],paths,manifest["hosts"],images,containers,network,
                            allow_partial=allow_partial,allow_upgrade_created=allow_upgrade_created)
    after=command(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+project])
    require(isinstance(after,str) and sorted(after.splitlines())==sorted(ids),
            "adoption_inventory_changed")
    # The project-label filter alone cannot detect foreign containers sharing PGDATA.
    require(plan.volume_users(manifest["pg_volume"], command)=={result["container_ids"]["postgres"]},
            "adoption_volume_users_mismatch")
    result["image_ids"]=images
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",required=True)
    p.add_argument("--manifest-sha256",required=True)
    a=p.parse_args()
    report={"schema":"chezhi.compose.adoption.v1","state":"hold","deployment_authorized":False,
            "production_ready":False,"database_identity_verified":False,"publisher_verified":False}
    try:
        result=collect(plan.read_manifest(a.manifest,a.manifest_sha256),plan.compose_preflight.command)
        report.update(state=result["state"],lifecycle=result["lifecycle"])
        evidence={"manifest_sha256":a.manifest_sha256,"inventory":result}
        report["inventory_sha256"]=hashlib.sha256(json.dumps(evidence,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    except (Hold,OSError,ValueError,TypeError,KeyError,AttributeError):
        pass
    print(json.dumps(report,separators=(",",":")))
    return 0 if report["state"]=="structure_verified" else 1


if __name__=="__main__":
    raise SystemExit(main())
