#!/usr/bin/env python3
"""Local private-directory scheduler fixture; no Android or live service."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile

os.umask(0o077)
spec=importlib.util.spec_from_file_location("watch",Path(__file__).with_name("paired-status-watch.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
with tempfile.TemporaryDirectory() as tmp:
    home=Path(tmp)
    root,work=home/".chezhi-license-staging",home/".chezhi-m9"
    for folder in (root,work,root/"managed-pairs"):
        folder.mkdir(mode=0o700)
    output=work/"paired-status.json"
    assert m.loop(home,False)==1
    assert json.loads(output.read_bytes())["state"]=="hold"
    marker=root/"card-recovery-enabled"
    marker.write_bytes(b"production\n")
    (root/"managed-pairs"/".daily.lock").touch(mode=0o600)
    assert m.loop(home,False)==0
    result=json.loads(output.read_bytes())
    assert result["state"]=="empty" and result["receipt_state"]=="unconfigured"
    (work/"paired-receipts").mkdir(mode=0o700)
    assert m.loop(home,False)==1
    assert json.loads(output.read_bytes())["state"]=="hold"
    (work/"paired-receipts").rmdir()
    with m.r.backup_lock(root/"managed-pairs"):
        assert m.loop(home,False)==1
    assert m.loop(home,False)==0
    lock=work/"paired-status.lock"
    with lock.open("rb") as fd:
        m.fcntl.flock(fd,m.fcntl.LOCK_EX|m.fcntl.LOCK_NB)
        try:
            m.loop(home,False)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("duplicate sampler accepted")
    marker.unlink()
    assert m.loop(home,False)==1
    assert json.loads(output.read_bytes())["state"]=="hold"
print("PASS PAIRED_STATUS_WATCH fixed private configuration, V12 marker, incomplete trust, concurrency and retry; no production execution")
