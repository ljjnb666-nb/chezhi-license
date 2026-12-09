#!/usr/bin/env python3
"""Real age and Ed25519 receipt signing contract.

Synthetic rehearsal and manual attestations test only the issuer's contract.
The real actual recovery rehearsal is exercised separately by the Go PG18 test.
Do not use fixture receipts in production.
"""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

os.umask(0o077)
spec = importlib.util.spec_from_file_location("receipt", Path(__file__).with_name("paired-receipt.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
t, r = m.t, m.r

def run(*args):
    return subprocess.run(list(map(str,args)), check=True, timeout=60,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout

def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return t.sha(raw)

def reject(fn):
    try:
        fn()
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return
    raise AssertionError("unsafe receipt accepted")

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    folders = {name: root / name for name in ("pairs","cipher","identity","sign","reports","out","bin")}
    for directory in folders.values():
        directory.mkdir(mode=0o700)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    pair = (now-dt.timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")+"-0123456789abcdef"
    source = folders["pairs"] / pair
    source.mkdir(mode=0o700)
    write(folders["pairs"] / ".daily.lock", b"")
    # Fixed fake native archive decoder is only for this contract test;
    # real native PG18 and actual recovery fixtures are separate mandatory gates.
    wrapper = folders["bin"] / "pg_restore"
    wrapper.write_text("#!/bin/sh\nif [ \"$1\" = --list ]; then\nprintf '1; 0 1 TABLE DATA public chezhi_cards fixture\\n2; 0 2 TABLE DATA chezhi_card_recovery expected fixture\\n3; 0 3 TABLE DATA chezhi_card_recovery policy fixture\\n'\nelif [ \"$1\" = --exit-on-error ]; then exit 0; else exit 1; fi\n")
    wrapper.chmod(0o700)
    os.environ["PATH"] = str(folders["bin"]) + ":" + os.environ["PATH"]
    files = []
    for name in t.LIMITS:
        payload = ("synthetic " + name).encode()
        files.append({"name":name,"bytes":len(payload),"sha256":write(source/name,payload)})
    manifest = write(source/"manifest.json",json.dumps({
        "version":1,"id":pair,"created_utc":(now-dt.timedelta(minutes=59)).isoformat().replace("+00:00","Z"),
        "database":"fixture","files":files},separators=(",",":")).encode())
    identity = folders["identity"] / "age"
    run("age-keygen","-o",identity)
    identity.chmod(0o600)
    recipient = run("age-keygen","-y",identity).decode().strip()
    cipher = t.export_pair(folders["pairs"],pair,recipient,folders["cipher"],manifest)
    wire = folders["cipher"] / (pair+".pair.age")
    key, pub, wrong = [folders["sign"]/n for n in ("private","public","wrong")]
    run("openssl","genpkey","-algorithm","ED25519","-out",key)
    run("openssl","pkey","-in",key,"-pubout","-out",pub)
    run("openssl","genpkey","-algorithm","ED25519","-out",wrong)
    for file in (key,pub,wrong):
        file.chmod(0o600)
    pub_digest=t.sha(pub.read_bytes())
    binary="a"*64
    report=folders["reports"]/"rehearsal.json"
    review=folders["reports"]/"review.json"
    record={
        "schema":"chezhi.pair.rehearsal-evidence.v1","pair_id":pair,"database":"fixture",
        "manifest_sha256":manifest,"server_binary_sha256":binary,"postgres_major":18,
        "ordinary_tables":15,"ordinary_rows":20,"verified_at":(now-dt.timedelta(minutes=2)).isoformat().replace("+00:00","Z"),
        "checks":{x:True for x in m.REHEARSAL_CHECKS},"pending":m.MANUAL_CHECKS,
        "full_recovery_receipt":False,"deletion_authorized":False}
    report_hash=write(report,json.dumps(record).encode())
    attestation={"schema":"chezhi.pair.independent-review.v1","pair_id":pair,"database":"fixture",
                 "manifest_sha256":manifest,"ciphertext_sha256":cipher,"rehearsal_sha256":report_hash,
                 "verified_at":(now-dt.timedelta(minutes=1)).isoformat().replace("+00:00","Z"),
                 "checks":m.MANUAL_CHECKS,"confirmation":m.CONFIRM}
    review_hash=write(review,json.dumps(attestation).encode())
    options=dict(pair=pair,database="fixture",ciphertext=wire,identity=identity,out=folders["out"],
                 signing_key=key,public_key=pub,public_digest=pub_digest,manifest_digest=manifest,
                 ciphertext_digest=cipher,binary_digest=binary,restore_commit="b"*40,
                 report=report,report_digest=report_hash,review=review,review_digest=review_hash,
                 confirm=m.CONFIRM,now=now)
    def issue(**updates):
        return m.publish_receipt(**(options|updates))
    reject(lambda:issue(confirm=""))
    reject(lambda:issue(report_digest="0"*64))
    reject(lambda:issue(review_digest="0"*64))
    reject(lambda:issue(signing_key=wrong))
    reject(lambda:issue(public_digest="0"*64))
    reject(lambda:issue(ciphertext_digest="0"*64))
    reject(lambda:issue(now=now+dt.timedelta(days=2)))
    bad=dict(attestation,checks=m.MANUAL_CHECKS[:-1])
    bad_hash=write(review,json.dumps(bad).encode())
    reject(lambda:issue(review_digest=bad_hash))
    write(review,json.dumps(attestation).encode())
    assert not list(folders["out"].iterdir())
    digest=issue()
    published=folders["out"]/pair
    assert len(digest)==64 and set(p.name for p in published.iterdir())=={
        pair+".json",pair+".sig","evidence.json","rehearsal.json","review.json"}
    receipt=json.loads((published/(pair+".json")).read_bytes())
    assert receipt["evidence_sha256"]==t.sha((published/"evidence.json").read_bytes())
    assert r.ReceiptVerifier(published,pub,pub_digest).verify(
        {"id":pair,"manifest_sha256":manifest,"completed":now-dt.timedelta(minutes=59)},"fixture",now)=="attested"
    reject(issue)
    assert wire.exists() and source.exists()
print("PASS PAIRED_RECEIPT real age and Ed25519 issuer contract, explicit independent review, digest and freshness binding, no overwrite; synthetic evidence only")
