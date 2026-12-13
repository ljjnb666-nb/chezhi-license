#!/usr/bin/env python3
"""U2 bounded, unprivileged Linux host resource observation.

Stdout only: no file publication, Docker, DB, shell, network calls or
machine-id/hostname/address/interface names. Run on the host, not in origin.
The node ID is independently provisioned by the operator; it is not a proof
of host identity. All measurements are advisory, not deployment permission.
"""
import argparse
import json
import os
from pathlib import Path
import re
import time

SCHEMA="chezhi.cloud.host-resources.v1"
MAX_BYTES=1<<50
MAX_COUNTER=(1<<64)-1
NODE=re.compile(r"[0-9a-f]{32}")


def bounded_read(path, limit):
    try:
        with Path(path).open("rb") as f:
            raw=f.read(limit+1)
        return raw.decode("ascii") if len(raw)<=limit else ""
    except (OSError,UnicodeError):
        return ""


def uint(value,limit=MAX_COUNTER):
    if not re.fullmatch(r"[0-9]{1,20}",value):
        return None
    n=int(value)
    return n if n<=limit else None


def cpu(raw):
    # guest and guest_nice are already included in user/nice.
    rows=[x.split()[1:] for x in raw.splitlines() if x.startswith("cpu ")]
    if len(rows)!=1 or not 8<=len(rows[0])<=10:
        return None
    values=[uint(x) for x in rows[0]]
    if any(x is None for x in values):
        return None
    return tuple(values[:8])


def cpu_usage(before,after):
    if before is None or after is None or any(b<a for a,b in zip(before,after)):
        return None
    diff=[b-a for a,b in zip(before,after)]
    total=sum(diff)
    if not total:
        return None
    # iowait counted as idle; steal counted in busy.
    return (10000*(total-diff[3]-diff[4]))//total


def memory(raw):
    data={}
    for line in raw.splitlines():
        name,sep,rest=line.partition(":")
        if name not in ("MemTotal","MemAvailable"):
            continue
        fields=rest.split()
        if not sep or name in data or len(fields)!=2 or fields[1]!="kB":
            return None
        n=uint(fields[0],MAX_BYTES//1024)
        if n is None:
            return None
        data[name]=n*1024
    return capacity(data.get("MemTotal"),data.get("MemAvailable"))


def capacity(total,available):
    if type(total) is not int or type(available) is not int or not 0<total<=MAX_BYTES or not 0<=available<=total:
        return None
    return {"total_bytes":total,"available_bytes":available}


def network(raw):
    # Per-interface delta before aggregation avoids a reset being hidden by
    # another interface's growth. Names never leave this local parser.
    lines=raw.splitlines()
    if len(lines)<2 or "Receive" not in lines[0] or "Transmit" not in lines[0]:
        return None
    result={}
    seen=set()
    for line in lines[2:]:
        name,sep,rest=line.rpartition(":")
        name=name.strip()
        fields=rest.split()
        if not sep or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}",name) or name in seen or len(fields)!=16:
            return None
        seen.add(name)
        values=[uint(x) for x in fields]
        if any(x is None for x in values):
            return None
        if name!="lo":
            result[name]=(values[0],values[8])
    return result if result else None


def network_rate(before,after,elapsed_ns):
    if not before or not after or set(before)!=set(after) or not 100_000_000<=elapsed_ns<=5_000_000_000:
        return None
    sums=[0,0]
    for name,values in before.items():
        for i,old in enumerate(values):
            delta=after[name][i]-old
            if delta<0:
                return None
            sums[i]+=delta
    rates=[n*1_000_000_000//elapsed_ns for n in sums]
    if any(n>MAX_BYTES for n in rates):
        return None
    return dict(receive_bytes_per_second=rates[0],transmit_bytes_per_second=rates[1])


def uptime(raw):
    fields=raw.split()
    if len(fields)!=2 or not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,9})?",fields[0]):
        return None
    return uint(fields[0].split(".")[0],3155760000)


def collect(node):
    if not isinstance(node,str) or not NODE.fullmatch(node) or node=="0"*32:
        raise ValueError("invalid node ID")
    c1=cpu(bounded_read("/proc/stat",262144))
    n1=network(bounded_read("/proc/net/dev",262144))
    start=time.monotonic_ns()
    time.sleep(.25)
    c2=cpu(bounded_read("/proc/stat",262144))
    n2=network(bounded_read("/proc/net/dev",262144))
    elapsed=time.monotonic_ns()-start
    try:
        fs=os.statvfs("/")
        disk=capacity(fs.f_blocks*fs.f_frsize,fs.f_bavail*fs.f_frsize)
    except OSError:
        disk=None
    return {"schema":SCHEMA,"node_id":node,"sampled_at_unix":int(time.time()),
            "cpu_busy_basis_points":cpu_usage(c1,c2) if 100_000_000<=elapsed<=5_000_000_000 else None,
            "memory":memory(bounded_read("/proc/meminfo",65536)),"root_disk":disk,
            "uptime_seconds":uptime(bounded_read("/proc/uptime",256)),
            "non_loopback_network":network_rate(n1,n2,elapsed)}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-id",required=True)
    args=parser.parse_args()
    if not NODE.fullmatch(args.node_id) or args.node_id=="0"*32:
        parser.error("invalid node ID")
    print(json.dumps(collect(args.node_id),separators=(",",":")))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
