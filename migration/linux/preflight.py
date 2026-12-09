#!/usr/bin/env python3
"""Read-only native Linux target inventory. Does not install, start or migrate.

Output is a fixed redacted JSON contract; no DSN, environment dump, command
line, address, hostname, secret or log content. PASS means this preflight
only, never deployment approval or domain/ICP compliance.
"""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess

GIB=1<<30
MIB=1<<20
PORTS=(18443,18444,18445,18446,18447,18448,55439)
TOOLS=("systemctl","python3","openssl","age","curl","ss","sha256sum","flock")
PG_TOOLS=("postgres","pg_ctl","initdb","psql","pg_dump","pg_restore")

def output(args):
    try:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         check=True,timeout=5,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
        return p.stdout.decode("ascii","replace") if len(p.stdout)<=262144 else None
    except (OSError,subprocess.SubprocessError):
        return None

def meminfo(raw):
    values={}
    for line in raw.splitlines():
        m=re.fullmatch(r"(MemTotal|MemAvailable|SwapTotal):\s+([0-9]+) kB",line)
        if m:
            values[m[1]]=int(m[2])*1024
    return values

def listeners(raw):
    if raw is None:
        return None
    found=set()
    for line in raw.splitlines():
        fields=line.split()
        # ss -H -ltn: state recv-q send-q local-address peer-address
        if len(fields)<5 or fields[0]!="LISTEN":
            return None
        port=fields[3].rsplit(":",1)[-1]
        if not port.isdigit():
            return None
        if int(port) in PORTS:
            found.add(int(port))
    return sorted(found)

def pg_major(raw):
    m=re.fullmatch(r"(?:postgres|pg_ctl|initdb|psql|pg_dump|pg_restore) \(PostgreSQL\) ([0-9]+)(?:\.[0-9]+)*(?:[ \t].*)?\n?",raw or "")
    return int(m[1]) if m else None

def assess(machine,system,cpus,memory,free_disk,tools,pg,occupied,systemd):
    blockers=[]
    if machine!="x86_64" or system!="Linux":
        blockers.append("unsupported_native_target")
    if cpus<2:
        blockers.append("cpu_below_candidate_baseline")
    if memory.get("MemTotal",0)<1536*MIB or memory.get("MemAvailable",0)<768*MIB:
        blockers.append("memory_below_candidate_baseline")
    if free_disk is None or free_disk<10*GIB:
        blockers.append("disk_below_candidate_baseline")
    if not systemd:
        blockers.append("systemd_unconfirmed")
    if any(not tools.get(name) for name in TOOLS):
        blockers.append("missing_base_dependencies")
    if any(pg.get(name)!=18 for name in PG_TOOLS):
        blockers.append("postgres18_tools_unconfirmed")
    if occupied is None:
        blockers.append("listener_inventory_unavailable")
    elif occupied:
        blockers.append("candidate_port_collision")
    return {"schema":"chezhi.linux.preflight.v1","state":"hold" if blockers else "preflight_pass",
            "architecture":"amd64" if machine=="x86_64" else "other","cpus":cpus,
            "memory_total_bytes":memory.get("MemTotal"),"memory_available_bytes":memory.get("MemAvailable"),
            "swap_bytes":memory.get("SwapTotal"),"root_free_bytes":free_disk,
            "systemd":systemd,"tools":tools,"postgres_major":pg,"occupied_candidate_ports":occupied,
            "blockers":blockers,"deployment_authorized":False}

def main():
    try:
        memory=meminfo(Path("/proc/meminfo").read_text())
    except OSError:
        memory={}
    try:
        fs=os.statvfs("/")
        disk=fs.f_bavail*fs.f_frsize
    except OSError:
        disk=None
    tools={name:bool(shutil.which(name,path="/usr/sbin:/usr/bin:/sbin:/bin")) for name in TOOLS}
    pg={name:pg_major(output(["/usr/lib/postgresql/18/bin/"+name,"--version"])) for name in PG_TOOLS}
    try:
        systemd=Path("/proc/1/comm").read_text().strip()=="systemd"
    except OSError:
        systemd=False
    report=assess(platform.machine(),platform.system(),len(os.sched_getaffinity(0)),memory,disk,tools,pg,
                  listeners(output(["/usr/bin/ss","-H","-ltn"])),systemd)
    print(json.dumps(report,separators=(",",":")))
    return 0 if report["state"]=="preflight_pass" else 1

if __name__=="__main__":
    raise SystemExit(main())
