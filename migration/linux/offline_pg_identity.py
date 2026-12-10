"""Hosted L2 fixture: observe a cleanly stopped PG18 cluster, never repair it.

The caller must hold the controller lock and prove the observed system ID
against trusted history. A matching physical ID is not a logical DB check.
"""
import re
from compose_plan import Hold, require, PROJECT, IDENTITY

PGDATA="/var/lib/postgresql/18/docker"


def parse_control(raw):
    require(isinstance(raw,str) and 0<len(raw)<=16384,"offline_pg_output")
    fields={}
    for line in raw.splitlines():
        key,sep,value=line.partition(":")
        if key.strip() in ("Database system identifier","Database cluster state"):
            require(sep and key.strip() not in fields,"offline_pg_duplicate")
            fields[key.strip()]=value.strip()
    identity=fields.get("Database system identifier","")
    require(re.fullmatch(r"[1-9][0-9]{9,19}",identity) and int(identity)<2**64,
            "offline_pg_system_id")
    require(fields.get("Database cluster state")=="shut down","offline_pg_not_clean")
    return identity


def observe_clean_cluster(volume,image_id,inventory,command,*,deployment_id=None,preprovisioned=False):
    if deployment_id is None:
        require(isinstance(volume,str) and re.fullmatch(r"chezhi-l2-real-[0-9]+-[0-9]+-data",volume),
                "offline_pg_fixture_volume")
    else:
        require(isinstance(deployment_id,str) and IDENTITY.fullmatch(deployment_id)
                and volume==f"{PROJECT}-{deployment_id}-pg18","offline_pg_cloud_volume")
    require(isinstance(image_id,str) and re.fullmatch(r"sha256:[0-9a-f]{64}",image_id),
            "offline_pg_image")
    before=inventory()
    require(type(preprovisioned) is bool,"offline_pg_preprovisioned_flag")
    if preprovisioned:
        # The caller must independently verify volume labels, absence of all
        # volume users and empty project before and after this readonly probe.
        require(deployment_id is not None and before=={},"offline_pg_preprovisioned_not_empty")
    else:
        require(set(before)=={"postgres","origin","license-gateway","admin-gateway"}
                and all(state=="exited" for state in before.values()),"offline_pg_writers_not_stopped")
    raw=command(["run","--rm","--pull","never","--network","none","--read-only",
                 "--cap-drop","ALL","--security-opt","no-new-privileges","--user","postgres",
                 "--memory","96m","--pids-limit","64","--env","LC_ALL=C",
                 "--mount","type=volume,src="+volume+",dst=/var/lib/postgresql,readonly,volume-nocopy",
                 "--entrypoint","/bin/sh",image_id,"-ec",
                 'test "$(cat "$1/PG_VERSION")" = 18 && test ! -e "$1/postmaster.pid" && exec pg_controldata "$1"',
                 "sh",PGDATA],timeout=30,allow_failure=True)
    require(inventory()==before,"offline_pg_inventory_changed")
    return parse_control(raw)
