#!/usr/bin/env python3
"""Synthetic private inventory and real lock checks; no production backup access."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import tempfile

os.umask(0o077)
spec=importlib.util.spec_from_file_location("status",Path(__file__).with_name("paired-status.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
now=dt.datetime(2026,12,9,12,tzinfo=dt.timezone.utc)
with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    root,out=base/"pairs",base/"ops"
    for p in (root,out):
        p.mkdir(mode=0o700)
    (root/".daily.lock").touch(mode=0o600)
    assert m.observe(root,"fixture",now)["state"]=="empty"
    pair_id="20261209T110000Z-0123456789abcdef"
    pair=root/pair_id
    pair.mkdir(mode=0o700)
    files=[]
    for name in m.t.LIMITS:
        payload=("private-canary-"+name).encode()
        (pair/name).write_bytes(payload)
        files.append(dict(name=name,bytes=len(payload),sha256=m.t.sha(payload)))
    (pair/"manifest.json").write_text(json.dumps(dict(version=1,id=pair_id,created_utc="2026-12-09T11:00:00Z",database="fixture",files=files)))
    sample=m.observe(root,"fixture",now)
    assert sample["state"]=="verified" and sample["count"]==1 and sample["receipt_state"]=="unconfigured"
    assert sample["attested"] is None and sample["logical_bytes"]==sum(x["bytes"] for x in files)
    raw=json.dumps(sample)
    assert pair_id not in raw and "private-canary" not in raw and "sha256" not in raw
    m.publish(out/"paired-status.json",sample)
    assert json.loads((out/"paired-status.json").read_bytes())==sample
    with m.r.backup_lock(root):
        assert m.observe(root,"fixture",now)["state"]=="hold"
    (pair/"vault.archive").write_bytes(b"damaged")
    hold=m.observe(root,"fixture",now)
    assert hold["state"]=="hold" and "count" not in hold
    m.publish(out/"paired-status.json",hold)
    assert json.loads((out/"paired-status.json").read_bytes())==hold
print("PASS PAIRED_STATUS redacted aggregate, independent timestamp, lock/tamper hold, no inferred receipt")
