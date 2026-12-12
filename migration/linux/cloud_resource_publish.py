#!/usr/bin/env python3
"""Publish only redacted host metrics into a dedicated reader-group directory.

Production paths fixed; directory and root-owned node identity preprovisioned.
No mkdir/chown, no Docker, no network requests, no arbitrary commands.
"""
import json
import os
from pathlib import Path
import secrets
import stat
import cloud_host_resources as metrics

WRITER=65530
READER_GROUP=65532
DIRECTORY="/run/chezhi-cloud-metrics"
NODE_FILE="/etc/chezhi/cloud-ops-node"
NAME="host-resources.json"

def require(ok):
    if not ok:
        raise ValueError("cloud_metrics_publication_boundary")

def node_id(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
                stat.S_IMODE(s.st_mode)==0o444 and s.st_nlink==1 and s.st_size==33)
        raw=os.read(fd,34)
        require(len(raw)==33 and raw.endswith(b"\n"))
        node=raw[:-1].decode("ascii")
        require(metrics.NODE.fullmatch(node) and node!="0"*32)
        return node
    finally:
        os.close(fd)

def publish(directory=DIRECTORY,node_file=NODE_FILE):
    require(os.geteuid()==WRITER and os.getegid()==READER_GROUP)
    node=node_id(node_file)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    temp=None
    try:
        s=os.fstat(fd)
        require(s.st_uid==WRITER and s.st_gid==READER_GROUP and stat.S_IMODE(s.st_mode)==0o750)
        try:
            old=os.stat(NAME,dir_fd=fd,follow_symlinks=False)
            require(stat.S_ISREG(old.st_mode) and old.st_uid==WRITER and old.st_gid==READER_GROUP
                    and stat.S_IMODE(old.st_mode)==0o640 and old.st_nlink==1)
        except FileNotFoundError:
            pass
        raw=(json.dumps(metrics.collect(node),separators=(",",":"))+"\n").encode("ascii")
        require(0<len(raw)<=4096 and node_id(node_file)==node)
        candidate=".sample-"+secrets.token_hex(16)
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
        os.replace(temp,NAME,src_dir_fd=fd,dst_dir_fd=fd)
        temp=None
        os.fsync(fd)
    finally:
        if temp is not None:
            os.unlink(temp,dir_fd=fd)
        os.close(fd)

if __name__=="__main__":
    publish()
