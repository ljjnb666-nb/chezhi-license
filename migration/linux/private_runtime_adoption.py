#!/usr/bin/env python3
"""V2 private management inventory gate, no lifecycle or adoption effects."""
import json
import runtime_adoption as a
import private_deployment_contract as v
import compose_plan as p
from compose_plan import require

ROLES = a.ROLES + ("private-unix",)


def verify_inventory(manifest, image_ids, containers, network, *, allow_partial=False, allow_upgrade_created=False):
    require(type(allow_partial) is bool and type(allow_upgrade_created) is bool
            and (not allow_upgrade_created or allow_partial), "private_adoption_partial_flag")
    m = v.validate_manifest(json.dumps(manifest))
    require(set(containers) == set(ROLES) and set(image_ids) == set(ROLES),
            "private_adoption_role_set")
    require(all(isinstance(x, str) and a.IMAGE_ID.fullmatch(x) for x in image_ids.values())
            and len(set(image_ids.values())) == len(ROLES), "private_adoption_image_ids")
    ids = {role: data["Id"] for role, data in containers.items()}
    require(all(isinstance(x, str) and a.ID.fullmatch(x) for x in ids.values())
            and len(set(ids.values())) == len(ROLES), "private_adoption_container_ids")
    paths = {role: m["inputs"][role.replace("-", "_")] for role in a.UIDS}
    base = a._verify_inventory(m["project"], m["pg_volume"], paths, m["hosts"],
                               {role: image_ids[role] for role in a.ROLES},
                               {role: containers[role] for role in a.ROLES}, network,
                               private_admin=True, allow_partial=allow_partial, allow_upgrade_created=allow_upgrade_created)
    data = containers["private-unix"]
    cfg, host, state = data["Config"], data["HostConfig"], data["State"]
    labels = cfg["Labels"]
    require(labels["com.docker.compose.project"] == m["project"]
            and labels["com.docker.compose.service"] == "private-unix"
            and labels["com.docker.compose.oneoff"].lower() == "false", "private_adoption_labels")
    require(data["Image"] == image_ids["private-unix"]
            and host["NetworkMode"] == "container:"+ids["postgres"]
            and cfg["User"] == "65535:"+str(m["private_admin"]["peer_gid"])
            and cfg["Entrypoint"] == ["/chezhi-private-unix"]
            and cfg["Cmd"] == ["serve", str(m["private_admin"]["peer_uid"])],
            "private_adoption_identity")
    require(host["ReadonlyRootfs"] is True and host.get("Privileged") is False
            and set(host.get("CapDrop") or []) == {"ALL"}
            and set(host.get("SecurityOpt") or []) == {"no-new-privileges:true"}
            and not any(host.get(k) for k in ("PortBindings", "PublishAllPorts", "CapAdd",
                    "Devices", "DeviceRequests", "Sysctls", "VolumesFrom", "GroupAdd", "Tmpfs"))
            and host.get("PidMode") != "host" and host.get("IpcMode") != "host"
            and host.get("UTSMode") != "host" and host.get("UsernsMode") in ("", None),
            "private_adoption_privilege_boundary")
    require(host["Memory"] == 32*a.MIB and host["PidsLimit"] == 32
            and host["RestartPolicy"]["Name"] == "no"
            and host["LogConfig"]["Type"] == "local"
            and host["LogConfig"]["Config"] == {"max-size":"10m", "max-file":"3"},
            "private_adoption_resource_boundary")
    env = a.environment(cfg.get("Env") or [])
    require(set(env).issubset({"PATH"}), "private_adoption_environment")
    require(len(data["Mounts"]) == 1, "private_adoption_mount_count")
    mount = data["Mounts"][0]
    require(mount["Type"] == "bind" and mount["Source"] == v.SOCKET_DIR
            and mount["Destination"] == v.SOCKET_DIR and mount["RW"] is True
            and mount.get("Propagation") == "rprivate", "private_adoption_socket_mount")
    require(state["Status"] in ("running", "exited")
            and (allow_partial or state["Status"] == base["lifecycle"])
            and state.get("Running") is (state["Status"]=="running")
            and not any(state.get(k) for k in ("OOMKilled", "Restarting", "Dead", "Paused")),
            "private_adoption_lifecycle")
    if base["lifecycle"] == "running":
        require(set((network.get("Containers") or {}).keys()) == {ids["postgres"]},
                "private_adoption_running_network")
    result = {"state":"structure_verified", "lifecycle":base["lifecycle"],
              "container_ids":ids, "image_ids":dict(image_ids)}
    if allow_partial:
        states = dict(base["states"], **{"private-unix":state["Status"]})
        result.update(states=states, lifecycle=states["postgres"] if len(set(states.values()))==1 else "partial")
    return result


def collect(manifest, release, command, *, input_check=v.verify_private_inputs):
    """Caller must independently verify the signed bundle before this gate.
    Result is point-in-time evidence, never an operation permit.
    """
    m = v.validate_manifest(json.dumps(manifest))
    v.verify_local(release, m, command)
    require(p.volume_confirmed(m, command), "private_adoption_volume")
    images = {role:release["images"][role.replace("-", "_")]["image_id"] for role in ROLES}
    query = ["ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project="+m["project"]]
    def snapshot():
        raw = command(query)
        require(isinstance(raw, str), "private_adoption_inventory_unavailable")
        ids = raw.splitlines()
        require(len(ids) == len(ROLES) and len(set(ids)) == len(ROLES)
                and all(a.ID.fullmatch(x) for x in ids), "private_adoption_container_count")
        containers = {}
        for cid in ids:
            item = a.inspect(command, ["container", "inspect", "--format", "{{json .}}", cid])
            role = item["Config"]["Labels"]["com.docker.compose.service"]
            require(role in ROLES and role not in containers and item["Id"] == cid,
                    "private_adoption_container_label")
            containers[role] = item
        network = a.inspect(command, ["network", "inspect", "--format", "{{json .}}", m["project"]+"_private"])
        result = verify_inventory(m, images, containers, network)
        require(p.volume_users(m["pg_volume"], command) == {result["container_ids"]["postgres"]},
                "private_adoption_volume_users")
        require(input_check(m, running=result["lifecycle"]=="running") is True,
                "private_adoption_inputs")
        return result
    result = snapshot()
    require(snapshot() == result, "private_adoption_inventory_changed")
    v.verify_local(release, m, command)
    return dict(result, deployment_authorized=False, production_ready=False,
                database_identity_verified=False, ssh_custody_verified=False)
