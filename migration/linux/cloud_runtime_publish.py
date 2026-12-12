#!/usr/bin/env python3
"""Redacted, pinned five-role Docker observation. Never a health or deployment gate.

The host-only caller has Docker daemon privilege. Only fixed inventory/inspect
commands are emitted; the business container must never receive that socket.
"""
import json
import os
import re
import stat
import subprocess
import time

import cloud_resource_publish as resources
import cloud_controller_publish as controller
import compose_plan as plan
import compose_preflight as preflight

SCHEMA="chezhi.cloud.runtime-status.v1"
DIRECTORY="/run/chezhi-cloud-runtime-status"
PIN="/etc/chezhi/cloud-runtime-binding.json"
NAME="runtime-status.json"
ROLES=("postgres","origin","license-gateway","admin-gateway","private-unix")
ID=re.compile(r"[0-9a-f]{64}")
IMAGE=re.compile(r"sha256:[0-9a-f]{64}")
QUERY=["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+plan.PROJECT]
FORMAT='{"id":{{json .Id}},"image":{{json .Image}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"role":{{json (index .Config.Labels "com.docker.compose.service")}},"oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},"status":{{json .State.Status}},"running":{{json .State.Running}},"paused":{{json .State.Paused}},"restarting":{{json .State.Restarting}},"oom":{{json .State.OOMKilled}},"dead":{{json .State.Dead}},"exit":{{json .State.ExitCode}},"started":{{json .State.StartedAt}},"finished":{{json .State.FinishedAt}},"health":{{with index .State "Health"}}{{json (index . "Status")}}{{else}}null{{end}}}'

def validate(data):
    plan.require(plan.exact_keys(data,("deployment_id","manifest_sha256","ids","images")),"cloud_runtime_pin_fields")
    for k,pattern in (("deployment_id",plan.IDENTITY),("manifest_sha256",plan.HEX)):
        v=data[k]
        plan.require(isinstance(v,str) and pattern.fullmatch(v) and v!="0"*len(v),"cloud_runtime_binding")
    for key,pattern in (("ids",ID),("images",IMAGE)):
        values=data[key]
        plan.require(plan.exact_keys(values,ROLES) and all(isinstance(v,str) and pattern.fullmatch(v) for v in values.values())
                     and len(set(values.values()))==len(ROLES),"cloud_runtime_pin_identity")
    return data

def read_pin(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        plan.require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
                     and stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=4096,"cloud_runtime_pin_file")
        raw=os.read(fd,4097)
        plan.require(len(raw)==s.st_size,"cloud_runtime_pin_size")
        return validate(json.loads(raw,object_pairs_hook=plan.unique_object))
    finally:
        os.close(fd)

def observe(pin,command):
    pin=validate(pin)
    def once():
        raw=command(list(QUERY))
        plan.require(isinstance(raw,str) and len(raw)<=1024,"cloud_runtime_query")
        ids=raw.splitlines()
        plan.require(len(ids)==len(ROLES) and set(ids)==set(pin["ids"].values()),"cloud_runtime_inventory")
        found={}
        for role in ROLES:
            cid=pin["ids"][role]
            raw=command(["container","inspect","--format",FORMAT,cid])
            plan.require(isinstance(raw,str) and len(raw)<=4096,"cloud_runtime_inspect")
            d=json.loads(raw,object_pairs_hook=plan.unique_object)
            plan.require(plan.exact_keys(d,("id","image","project","role","oneoff","status","running","paused","restarting","oom","dead","exit","started","finished","health")),"cloud_runtime_fields")
            plan.require(d["id"]==cid and d["image"]==pin["images"][role] and d["project"]==plan.PROJECT and d["role"]==role
                and isinstance(d["oneoff"],str) and d["oneoff"].lower()=="false","cloud_runtime_identity")
            s=d["status"]
            plan.require(s in ("created","running","paused","restarting","removing","exited","dead")
                and all(type(d[k]) is bool for k in ("running","paused","restarting","oom","dead"))
                and type(d["exit"]) is int and 0<=d["exit"]<=255
                and all(isinstance(d[k],str) and 0<len(d[k])<=64 for k in ("started","finished"))
                and d["health"] in (None,"starting","healthy","unhealthy"),"cloud_runtime_state")
            plan.require((s=="running" and d["running"] and not any(d[k] for k in ("paused","restarting","oom","dead")))
                or (s=="paused" and d["running"] and d["paused"])
                or (s=="restarting" and d["restarting"])
                or (s in ("created","exited","dead","removing") and not d["running"]),
                "cloud_runtime_state_conflict")
            found[role]=d
        reread=command(list(QUERY))
        plan.require(isinstance(reread,str) and len(reread)<=1024,"cloud_runtime_inventory_changed")
        current=reread.splitlines()
        plan.require(len(current)==len(ROLES) and set(current)==set(ids),"cloud_runtime_inventory_changed")
        return found
    try:
        before=once()
        plan.require(once()==before,"cloud_runtime_observation_changed")
        roles={}
        for role,d in before.items():
            s=d["status"]
            if s=="exited" and (d["oom"] or d["exit"]!=0):
                s="failed"
            roles[role]={"state":s,"health":(d["health"] or "not_configured") if s=="running" else "not_running"}
        return roles
    except (plan.Hold, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError):
        return {role:{"state":"unknown","health":"unknown"} for role in ROLES}

def sample(node,pin,command):
    started=int(time.time())
    roles=observe(pin,command)
    return {"schema":SCHEMA,"node_id":node,"deployment_id":pin["deployment_id"],
            "manifest_sha256":pin["manifest_sha256"],"sampled_at_unix":started,"roles":roles}

def publish(directory=DIRECTORY,node_file=resources.NODE_FILE,pin_file=PIN,binding_file=controller.BINDING,fence_file=controller.FENCE):
    plan.require(os.geteuid()==0 and os.getegid()==resources.READER_GROUP,"cloud_runtime_publisher")
    with controller.publication_fence(fence_file) as locked:
        controller.require_publication_unblocked(fence_file)
        node=resources.node_id(node_file)
        pin=read_pin(pin_file)
        approved=controller.binding(binding_file)
        plan.require(all(pin[k]==approved[k] for k in approved),"cloud_runtime_controller_binding")
        data=sample(node,pin,preflight.command)
        plan.require(read_pin(pin_file)==pin and controller.binding(binding_file)==approved and resources.node_id(node_file)==node,
                     "cloud_runtime_binding_changed")
        locked()
        controller.require_publication_unblocked(fence_file)
        controller.publish_redacted(directory,NAME,data)
        locked()
        controller.require_publication_unblocked(fence_file)

if __name__=="__main__":
    publish()
