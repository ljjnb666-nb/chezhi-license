"""Hosted-only offline application replacement and explicit pre-start switchback.

Synthetic isolated clone only; metadata-only candidate image, no actual new
business code, production permit, fresh backup custody, or upgrade executor.
"""
import copy
import json
import os
import subprocess
import time

import compose_lifecycle_fixture as base
import database_identity as db
import deployment_txn as txn
import private_deployment_contract as contract
import private_runtime_adoption as adoption
import private_upgrade as upgrade
from compose_plan import require, Hold
from offline_pg_identity import observe_clean_cluster


def verify_upgrade(root,manifest,ids,images,run,snapshot,compose,env,check_inputs,request):
    project=base.fixture_scope(root,os.environ)
    db_pin=base.verified_db_baseline(root,project)
    def online(current):
        raw=run(["exec",current["postgres"],"psql","-X","-w","-U","chezhi_migrator","-d","chezhi",
                 "-v","ON_ERROR_STOP=1","-Atqc",db.QUERY],timeout=10)
        return db.verify(raw,db_pin)["system_identifier"]
    system_id=online(ids)
    candidate=project+"-v2-upgrade:ci"
    require(run(["image","ls","-q",candidate])=="","private_upgrade_fixture_existing_image")
    subprocess.run(base.DOCKER+["build","--network","none","--pull=false","-t",candidate,"-"],
                   input=b"FROM chezhi-l2-origin:ci\nLABEL com.chezhi.fixture-v2-upgrade=1\n",
                   env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True,timeout=60)
    new_images=dict(images,origin=run(["image","inspect","--format","{{.Id}}",candidate]))
    require(new_images["origin"]!=images["origin"],"private_upgrade_fixture_same_image")
    new_manifest=copy.deepcopy(manifest)
    new_manifest["images"]["origin"]="fixture-origin@"+new_images["origin"]
    # Test-only metadata for structural contract; no publisher trust claim.
    def release(m,im,sequence):
        items={r:{"reference":m["images"][r],"image_id":im[r.replace("_","-")]} for r in contract.SERVICES}
        for i,r in enumerate(("paired_backup","paired_rehearsal"),start=1):
            tag="chezhi-l2-"+r.replace("_","-")+":ci"
            iid=run(["image","inspect","--format","{{.Id}}",tag])
            items[r]={"reference":"fixture-"+r.replace("_","-")+"@"+iid,"image_id":iid}
        return dict(schema=contract.RELEASE,source_commit=str(sequence)*40,sequence=sequence,
                    platform="linux/amd64",images=items,files=dict.fromkeys(contract.FILES,"a"*64))
    old_release=release(manifest,images,1)
    new_release=release(new_manifest,new_images,2)
    roles=upgrade.transition(manifest,new_manifest,old_release,new_release)
    require(roles==("origin",),"private_upgrade_fixture_roles")
    def inspect(m,im):
        return snapshot(allow_partial=True,allow_upgrade_created=True,
                        selected_manifest=m,selected_images=im)
    def offline(m,im,current):
        def inventory():
            r=inspect(m,im)
            require(r["container_ids"]==current and all(s in ("exited","created") for s in r["states"].values()),
                    "private_upgrade_fixture_writers")
            return dict.fromkeys(adoption.a.ROLES,"exited")
        def command(args,*,timeout,allow_failure):
            try:
                return run(args,timeout=timeout)
            except subprocess.SubprocessError:
                if allow_failure:
                    return None
                raise
        check_inputs(False)
        require(observe_clean_cluster(m["pg_volume"],im["postgres"],inventory,command,
                    deployment_id=m["deployment_id"])==system_id,"private_upgrade_fixture_db")
    def switch(m,im,previous,tag):
        prior=env["CHEZHI_ORIGIN_IMAGE"]
        try:
            env["CHEZHI_ORIGIN_IMAGE"]=tag
            run(compose+upgrade.switch_args(roles),timeout=90)
        finally:
            env["CHEZHI_ORIGIN_IMAGE"]=prior
        report=inspect(m,im)
        current=upgrade.verify_replacement(previous,report,roles,im)
        offline(m,im,current)
        return current
    def policy_at(step,phase):
        steps=txn.PLANS["upgrade"]
        count=steps.index(step)
        record=dict(schema=txn.SCHEMA,transaction_id="a"*32,deployment_id=manifest["deployment_id"],
                    manifest_sha256="b"*64,operation="upgrade",phase=phase,
                    receipts=[dict(step=s,evidence_sha256="c"*64) for s in steps[:count]])
        return upgrade.rollback_policy(record)["state"]
    try:
        for role in reversed(adoption.ROLES):
            run(["stop",ids[role]],timeout=45)
        offline(manifest,images,ids)
        candidate_ids=switch(new_manifest,new_images,ids,candidate)
        require(policy_at("start_database","ready")=="offline_switchback_review_only",
                "private_upgrade_fixture_before_start_policy")
        # Explicit review-only switchback, before candidate has EVER started.
        original_tag=env["CHEZHI_ORIGIN_IMAGE"]
        restored_ids=switch(manifest,images,candidate_ids,original_tag)
        require(restored_ids["postgres"]==ids["postgres"] and restored_ids["private-unix"]==ids["private-unix"],
                "private_upgrade_fixture_fixed_ids")
        print("L4_V2_REAL_OFFLINE_SWITCH_AND_PRESTART_SWITCHBACK PASS",flush=True)
        # Return the reviewed OLD image to a healthy running state before
        # starting the separate durable upgrade rehearsal.
        current=restored_ids
        for role in adoption.ROLES:
            run(["start",current[role]],timeout=45)
            if role=="postgres":
                deadline=time.monotonic()+30
                while run(["inspect","--format","{{.State.Health.Status}}",current[role]])!="healthy":
                    require(time.monotonic()<deadline,"private_upgrade_fixture_pg_ready")
                    time.sleep(.25)
            if role=="origin":
                deadline=time.monotonic()+25
                while True:
                    try:
                        run(["exec",current[role],"/chezhi-server","health-probe"],timeout=5)
                        break
                    except subprocess.SubprocessError:
                        require(time.monotonic()<deadline,"private_upgrade_fixture_origin_ready")
                        time.sleep(.25)
        check_inputs(True)
        require(online(current)==system_id and inspect(manifest,images)["container_ids"]==current,
                "private_upgrade_fixture_switchback_identity")
        request(current)
        from private_v2_upgrade_journal_fixture import verify_durable_upgrade
        verify_durable_upgrade(root,manifest,new_manifest,old_release,new_release,current,images,new_images,
            run,inspect,offline,online,compose,env,check_inputs,request,candidate,db_pin,system_id)
    finally:
        # Outer fixture owns Compose teardown. Keep candidate image present
        # until the container is removed by that teardown.
        pass
