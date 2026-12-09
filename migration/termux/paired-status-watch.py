#!/usr/bin/env python3
"""Local V12 status scheduler; no backup, network, restore or deletion.

Install only after explicit maintenance approval. One process per private
M9 directory. Uses fixed paths, independently pinned public key if present,
and the bounded paired-status producer. A missing marker never certifies V12.
"""
import argparse
import datetime as dt
import fcntl
import importlib.util
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_status", Path(__file__).with_name("paired-status.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
r,t = s.r,s.t
require = t.require
INTERVAL=300
RETRY=60
HOME_NAMES={"/data/data/com.termux/files/home","/data/user/0/com.termux/files/home"}

def private_marker(path):
    return r.read_private(path,11)==b"production\n"

def once(home):
    work=home/".chezhi-m9"
    root=home/".chezhi-license-staging"
    t.private_dir(work)
    output=work/"paired-status.json"
    now=dt.datetime.now(dt.timezone.utc)
    try:
        t.private_dir(root)
        require(private_marker(root/"card-recovery-enabled"))
        # Only public verification material belongs here. Missing all three
        # means independent receipt verification is not configured.
        trust=work/"paired-trust"
        inbox=work/"paired-receipts"
        pub=trust/"receipt-ed25519.pub"
        pin=trust/"receipt-public-sha256"
        present=[os.path.lexists(x) for x in (pub,pin,inbox)]
        verifier=None
        if any(present):
            require(all(present))
            t.private_dir(trust)
            digest=r.read_private(pin,65)
            require(re.fullmatch(rb"[0-9a-f]{64}\n",digest))
            verifier=r.ReceiptVerifier(inbox,pub,digest.decode().strip())
        result=s.observe(root/"managed-pairs","chezhi",now,verifier)
    except (t.Hold,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        result={"schema":s.SCHEMA,"sampled_at":s.stamp(now),"state":"hold"}
    s.publish(output,result)
    return result["state"] in ("verified","empty")

def loop(home,watch):
    work=home/".chezhi-m9"
    t.private_dir(work)
    fd=os.open(work/"paired-status.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                and stat.S_IMODE(st.st_mode)==0o600)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGALRM,t.alarm_handler)
        while True:
            signal.alarm(600)
            try:
                ok=once(home)
            finally:
                signal.alarm(0)
            print("PAIRED_STATUS_SAMPLED" if ok else "PAIRED_STATUS_HOLD",flush=True)
            if not watch:
                return 0 if ok else 1
            time.sleep(INTERVAL if ok else RETRY)
    finally:
        os.close(fd)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("once","watch"))
    a=parser.parse_args()
    os.umask(0o077)
    try:
        home=Path.home()
        require(str(home) in HOME_NAMES and os.uname().machine=="aarch64")
        return loop(home,a.operation=="watch")
    except (t.Hold,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("PAIRED_STATUS_WATCH_HOLD",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
