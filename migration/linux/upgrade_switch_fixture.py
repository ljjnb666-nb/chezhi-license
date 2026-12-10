"""Hosted-only offline replacement rehearsal after real M14 pair restore.

Candidate origin has a changed image configuration label, not new business code.
Tests the Docker switch primitive and stopped/created boundary, not production
release trust, upgrade journal rotation or a schema migration.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

import compose_lifecycle_fixture as base
import deployment_txn as txn
import runtime_adoption as adoption
import upgrade_switch as switch
from offline_pg_identity import observe_clean_cluster
from compose_plan import Hold, require


def main(root):
    f=base.Fixture(root,recovering=True)
    require(f.inventory()=={"postgres":"running","origin":"exited","license-gateway":"exited",
                            "admin-gateway":"exited"},"upgrade_fixture_initial_state")
    with txn.locked(str(root/"controller")) as journal:
        base.verify_install_lineage(f,journal)
        require(journal.read()["phase"]=="committed","upgrade_fixture_history")
    old_ids=dict(f.ids)
    image="chezhi-l2-origin-switch-"+os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]+":ci"
    # Exact same binary; a metadata-only distinct candidate config ID.
    subprocess.run(base.DOCKER+["build","--network","none","--pull=false","-t",image,"-"],
                   input=b"FROM chezhi-l2-origin:ci\nLABEL com.chezhi.fixture-switch=1\n",
                   env=f.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=60)
    try:
        new_image=f.run(["image","inspect","--format","{{.Id}}",image])
        require(adoption.IMAGE_ID.fullmatch(new_image) and new_image!=f.image_ids["origin"],
                "upgrade_fixture_candidate_image")
        require(f.database_identity()==f.system_id,"upgrade_fixture_source_db")
        f.run(["stop","--time","30",old_ids["postgres"]],timeout=55)
        require(f.offline_identity()==f.system_id,"upgrade_fixture_clean_pg")
        images=dict(f.image_ids,origin=new_image)
        roles=("origin",)
        paths={"origin":str(root/"runtime"),"license-gateway":str(root/"gateway"),
               "admin-gateway":str(root/"admin")}
        hosts={"license":"license.fixture.invalid","admin":"admin.fixture.invalid"}
        def inspect():
            ids=f.run(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+f.project]).splitlines()
            require(len(ids)==4 and len(set(ids))==4 and all(adoption.ID.fullmatch(x) for x in ids),
                    "upgrade_fixture_project_inventory")
            containers={}
            for cid in ids:
                item=json.loads(f.run(["container","inspect","--format","{{json .}}",cid]))
                role=item["Config"]["Labels"]["com.docker.compose.service"]
                require(role in adoption.ROLES and role not in containers and item["Id"]==cid,
                        "upgrade_fixture_role")
                containers[role]=item
            network=json.loads(f.run(["network","inspect","--format","{{json .}}",f.project+"_private"]))
            result=adoption.verify_inventory(f.project,f.env["CHEZHI_PG_VOLUME"],paths,hosts,images,
                       containers,network,allow_partial=True,allow_upgrade_created=True)
            result["image_ids"]=images
            require(set(f.run(["ps","-aq","--no-trunc","--filter","volume="+f.env["CHEZHI_PG_VOLUME"]]).splitlines())
                    =={old_ids["postgres"]},"upgrade_fixture_volume_users")
            return result
        # No operation is allowed to start the candidate here.
        f.env["CHEZHI_ORIGIN_IMAGE"]=image
        f.run(f.compose+switch.switch_args(roles),timeout=120)
        ids=switch.verify_replacement(old_ids,inspect(),roles,images)
        print("compose_upgrade_offline_application_switch PASS",flush=True)
        def offline():
            require(switch.verify_replacement(old_ids,inspect(),roles,images)==ids,
                    "upgrade_fixture_switch_changed")
            return dict.fromkeys(adoption.ROLES,"exited")
        require(observe_clean_cluster(f.env["CHEZHI_PG_VOLUME"],images["postgres"],offline,f.run)
                ==f.system_id,"upgrade_fixture_offline_identity")
        # Independently reopen observation after the command; never repeat it.
        require(switch.verify_replacement(old_ids,inspect(),roles,images)==ids,
                "upgrade_fixture_observation")
        print("compose_upgrade_switch_observe_without_replay PASS",flush=True)
        # Deliberately enter forward-only recovery boundary now.
        f.ids=ids
        f.image_ids=images
        f.images["origin"]=image
        f.run(["start",ids["postgres"]],timeout=55)
        require(f.eventually(lambda:f.database_identity()==f.system_id),"upgrade_fixture_database_start")
        f.run(["start",ids["origin"]],timeout=55)
        require(f.eventually(f.origin_ready),"upgrade_fixture_origin_start")
        require(f.run(["exec",ids["origin"],"/chezhi-server","db-check","--runtime"]) is not None,
                "upgrade_fixture_origin_db")
        for role in adoption.ROLES[2:]:
            f.run(["start",ids[role]],timeout=55)
        require(f.eventually(lambda:f.gateway_status(False)=="404" and f.gateway_status(True)=="403"),
                "upgrade_fixture_gateway_health")
        require(f.all_running(base.SERVICES) and f.database_identity()==f.system_id and
                inspect()["container_ids"]==ids,"upgrade_fixture_final_identity")
        print("compose_upgrade_restart_same_postgres_and_gateway_health PASS",flush=True)
    finally:
        # The enclosing hosted shell owns stack cleanup; remove only a test tag
        # if Docker permits it. No container/volume removal here.
        f.run(["image","rm",image],allow_failure=True)


if __name__=="__main__":
    try:
        require(len(sys.argv)==2,"upgrade_fixture_root")
        main(Path(sys.argv[1]))
    except Hold as exc:
        print("compose_upgrade_fixture HOLD "+str(exc),file=sys.stderr)
        raise SystemExit(1)
