#!/usr/bin/env python3
"""Root-owned redacted controller journal observation, not live health.

Fixed production locations. No Docker, DB, network, journal writes, key
material or operation execution. Independent binding must be provisioned.
"""
from datetime import datetime, timezone
import json
import os
import secrets
import stat
import time

import cloud_resource_publish as resources
import compose_plan as plan
import ops_status

SCHEMA="chezhi.cloud.controller-status.v1"
DIRECTORY="/run/chezhi-cloud-controller-status"
STATE="/var/lib/chezhi/controller"
BINDING="/etc/chezhi/cloud-controller-binding.json"
NAME="controller-status.json"
FIELDS={
    "state":{"hold","busy","uninitialized","recorded","maintenance"},
    "lifecycle":{"unknown","start_recorded","stop_recorded","install_recorded","activation_recorded","upgrade_recorded","pending","ready"},
    "daily_backup":{"unknown","missing","recorded_today","daily_due","identity_hold","clock_hold","reconciliation_required"},
}

def binding(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        plan.require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
                     s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=1024,
                     "cloud_controller_binding_file")
        raw=os.read(fd,1025)
        plan.require(len(raw)==s.st_size,"cloud_controller_binding_size")
        data=json.loads(raw,object_pairs_hook=plan.unique_object)
        plan.require(plan.exact_keys(data,("deployment_id","manifest_sha256")),"cloud_controller_binding_fields")
        for key,pattern in (("deployment_id",plan.IDENTITY),("manifest_sha256",plan.HEX)):
            value=data[key]
            plan.require(isinstance(value,str) and pattern.fullmatch(value) and value!="0"*len(value),
                         "cloud_controller_binding_value")
        return data
    finally:
        os.close(fd)

def sample(state_dir,node,approved):
    now=datetime.now(timezone.utc)
    data=ops_status.report(state_dir,now.date().isoformat(),
        expected_binding=(approved["deployment_id"],approved["manifest_sha256"]))
    plan.require(all(isinstance(data.get(key),str) and data[key] in allowed for key,allowed in FIELDS.items())
        and all(data.get(key) is False for key in ("live_health_verified","live_integrity_verified",
                  "restore_verified","deployment_authorized","production_ready")),"cloud_controller_projection")
    return dict(schema=SCHEMA,node_id=node,**approved,sampled_at_unix=int(now.timestamp()),
                **{key:data[key] for key in FIELDS})

def publish(directory=DIRECTORY,state_dir=STATE,node_file=resources.NODE_FILE,binding_file=BINDING):
    plan.require(os.geteuid()==0 and os.getegid()==resources.READER_GROUP,"cloud_controller_publisher_identity")
    node=resources.node_id(node_file)
    approved=binding(binding_file)
    data=sample(state_dir,node,approved)
    plan.require(binding(binding_file)==approved and resources.node_id(node_file)==node,
                 "cloud_controller_binding_changed")
    publish_redacted(directory,NAME,data)

def publish_redacted(directory,name,data):
    plan.require(os.geteuid()==0 and os.getegid()==resources.READER_GROUP
                 and name in ("controller-status.json","runtime-status.json"),"cloud_status_publisher")
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    temp=None
    try:
        s=os.fstat(fd)
        plan.require(s.st_uid==0 and s.st_gid==resources.READER_GROUP and stat.S_IMODE(s.st_mode)==0o750,
                     "cloud_controller_directory")
        try:
            old=os.stat(name,dir_fd=fd,follow_symlinks=False)
            plan.require(stat.S_ISREG(old.st_mode) and old.st_uid==0 and old.st_gid==resources.READER_GROUP
                         and old.st_nlink==1 and stat.S_IMODE(old.st_mode)==0o640,"cloud_controller_existing_file")
        except FileNotFoundError:
            pass
        raw=(json.dumps(data,separators=(",",":"))+"\n").encode("ascii")
        plan.require(0<len(raw)<=4096,"cloud_status_size")
        candidate=".status-"+secrets.token_hex(16)
        out=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o640,dir_fd=fd)
        # Cleanup owns only a file successfully created by this invocation.
        temp=candidate
        try:
            os.fchmod(out,0o640)
            with os.fdopen(out,"wb",closefd=False) as f:
                f.write(raw)
                f.flush()
            os.fsync(out)
        finally:
            os.close(out)
        os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
        temp=None
        os.fsync(fd)
    finally:
        if temp is not None:
            os.unlink(temp,dir_fd=fd)
        os.close(fd)

if __name__=="__main__":
    publish()
