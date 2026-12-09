#!/usr/bin/env python3
"""Explicit one-pair purge after separately signed independent custody review.

Never scheduled. Requires a new, short-lived, pair-specific permit signed by
the pinned independent verifier, in addition to the existing restore receipt.
Only two payload files in a retired pair may be unlinked. Audit evidence and
manifest remain. Native trusted private paths and cooperating daily lock are
required. A signed permit authenticates the verifier's claims, not physical
independence or future recoverability. No production execution is authorized
by installation of this tool.
"""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_retire", Path(__file__).with_name("paired-retire.py"))
retire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retire)
r, t = retire.r, retire.t
require = t.require
SCHEMA = "chezhi.pair.purge-permit.v1"
CONFIRM = "PERMANENTLY_ERASE_ONE_RETIRED_PAYLOAD"
CHECKS = ["independent_ciphertext_reauthenticated_now",
          "independent_recovery_keys_accessible_now",
          "full_restore_evidence_reviewed",
          "independent_copy_retention_confirmed"]
MAX_AGE = dt.timedelta(hours=24)

def verify_permit(raw, sig, public, pair, database, manifest, receipt_raw, now):
    require(len(sig) == 64)
    with tempfile.TemporaryDirectory(prefix="pair-purge-verify-") as tmp:
        base = Path(tmp)
        for name, data in (("pub", public), ("permit", raw), ("sig", sig)):
            (base / name).write_bytes(data)
        r.run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(base / "pub"),
                       "-rawin", "-in", str(base / "permit"), "-sigfile", str(base / "sig")])
    m = json.loads(raw, object_pairs_hook=t.unique_object)
    require(isinstance(m, dict) and set(m) == {
        "schema", "pair_id", "database", "manifest_sha256", "receipt_sha256",
        "ciphertext_sha256", "verified_at", "expires_at", "checks", "confirmation"})
    receipt = json.loads(receipt_raw, object_pairs_hook=t.unique_object)
    require(m["schema"] == SCHEMA and m["pair_id"] == pair and m["database"] == database)
    require(m["manifest_sha256"] == manifest and m["receipt_sha256"] == t.sha(receipt_raw))
    require(m["ciphertext_sha256"] == receipt["ciphertext_sha256"])
    require(m["checks"] == CHECKS and m["confirmation"] == CONFIRM)
    issued, expires = r.utc(m["verified_at"]), r.utc(m["expires_at"])
    require(r.utc(receipt["verified_at"]) <= issued <= now < expires)
    require(dt.timedelta(0) < expires-issued <= MAX_AGE and now-issued <= MAX_AGE)

def validate_retired(folder, pair_id, database, manifest_digest, public_key, public_digest, now, complete):
    t.private_dir(folder)
    require({x.name for x in folder.iterdir()} == {pair_id, pair_id+".json", pair_id+".sig", "retirement.json"})
    raw, sig = retire.receipt_bytes(folder, pair_id)
    require(r.read_private(folder/"retirement.json",8192) ==
            retire.canonical_record(pair_id,database,manifest_digest,raw,sig))
    payload = folder/pair_id
    t.private_dir(payload)
    manifest = r.read_private(payload/"manifest.json",8192)
    meta = t.manifest(manifest,pair_id,manifest_digest)
    require(meta["database"] == database)
    require(r.stamp(pair_id) <= r.utc(meta["created_utc"]) <= now)
    names = {x.name for x in payload.iterdir()}
    allowed = {"manifest.json", *t.LIMITS}
    require(names <= allowed and "manifest.json" in names)
    if complete:
        require(names == allowed)
    for row in meta["files"]:
        if row["name"] in names:
            with t.input_file(payload/row["name"],t.LIMITS[row["name"]]) as (src,size):
                require(size == row["bytes"] and t.hash_stream(src) == row["sha256"])
    record = {"id":pair_id,"manifest_sha256":manifest_digest,"completed":r.utc(meta["created_utc"])}
    v = r.ReceiptVerifier(folder,public_key,public_digest)
    require(v.verify(record,database,now) == "attested")
    return raw, payload, meta

def unlink_payload(path):
    path.unlink()
    t.sync_dir(path.parent)

def purge(root,receipts,quarantine,ledger,public_key,public_digest,database,pair_id,
          manifest_digest,permit_file,signature_file,confirm,now):
    require(confirm == CONFIRM and t.ID.fullmatch(pair_id))
    t.digest_ok(manifest_digest)
    retire.independent_dirs(root,receipts,quarantine,ledger,public_key.parent,permit_file.parent)
    require(signature_file.parent == permit_file.parent)
    require(quarantine.stat().st_dev == ledger.stat().st_dev == root.stat().st_dev)
    verifier = r.ReceiptVerifier(receipts,public_key,public_digest)
    permit = r.read_private(permit_file,8192)
    signature = r.read_private(signature_file,64)
    source = quarantine/pair_id
    entry = ledger/pair_id
    moved = entry/"retired"
    names = {"permit.json","permit.sig"}
    with r.backup_lock(root):
        plan = r.plan_locked(root,verifier,database,now)
        # Always retain two active intact local copies AND a fresh attested
        # local restore point. The selected pair must not be active/inbox.
        require(plan["count"] >= 2 and any(x["receipt"] == "attested" for x in plan["pairs"]))
        require(not os.path.lexists(root/pair_id))
        require(not os.path.lexists(receipts/(pair_id+".json")) and
                not os.path.lexists(receipts/(pair_id+".sig")))
        require(not (os.path.lexists(source) and os.path.lexists(moved)))
        if os.path.lexists(source):
            raw,_,_ = validate_retired(source,pair_id,database,manifest_digest,public_key,public_digest,now,True)
        else:
            require(os.path.lexists(moved))
            raw,_,_ = validate_retired(moved,pair_id,database,manifest_digest,public_key,public_digest,now,False)
        verify_permit(permit,signature,verifier.key,pair_id,database,manifest_digest,raw,now)
        if not os.path.lexists(entry):
            require(os.path.lexists(source))
            # Ledger is independent of quarantine; completed audit records
            # never consume the bounded active or retirement inventory.
            with tempfile.TemporaryDirectory(prefix=".purge-",dir=ledger) as tmp:
                stage=Path(tmp)/"entry"
                stage.mkdir(mode=0o700)
                for name,data in (("permit.json",permit),("permit.sig",signature)):
                    with t.output_file(stage/name) as dst:
                        dst.write(data)
                t.sync_dir(stage)
                t.publish_dir(stage,entry)
        t.private_dir(entry)
        present={x.name for x in entry.iterdir()}
        require(present == names or present == names|{"retired"} or present == names|{"retired","result.json"})
        require(r.read_private(entry/"permit.json",8192)==permit and
                r.read_private(entry/"permit.sig",64)==signature)
        if os.path.lexists(source):
            require(present == names)
            # Full validated retired entry moves atomically into the durable
            # intent ledger. No unlink before both parent directories sync.
            t.publish_dir(source,moved)
            t.sync_dir(quarantine)
        raw,payload,meta=validate_retired(moved,pair_id,database,manifest_digest,public_key,public_digest,now,False)
        verify_permit(permit,signature,verifier.key,pair_id,database,manifest_digest,raw,now)
        t.sync_dir(entry)
        t.sync_dir(quarantine)
        t.sync_dir(ledger)
        result={"schema":"chezhi.pair.purge-result.v1","pair_id":pair_id,"manifest_sha256":manifest_digest,
                "permit_sha256":t.sha(permit),"payload_removed":True,
                "logical_bytes":sum(x["bytes"] for x in meta["files"])}
        encoded=json.dumps(result,sort_keys=True,separators=(",",":")).encode()
        if os.path.lexists(entry/"result.json"):
            require(r.read_private(entry/"result.json",8192)==encoded)
            require({x.name for x in payload.iterdir()}=={"manifest.json"})
            return result
        # The only deletion path. No recursive removal, no symlink following,
        # no database connection, and no deletion of receipts or manifest.
        for name in t.LIMITS:
            path=payload/name
            if os.path.lexists(path):
                unlink_payload(path)
        require({x.name for x in payload.iterdir()}=={"manifest.json"})
        t.sync_dir(payload)
        with t.output_file(entry/"result.json") as dst:
            dst.write(encoded)
        t.sync_dir(entry)
        t.sync_dir(ledger)
        return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("root","receipts","quarantine","ledger","public_key"):
        parser.add_argument(name,type=Path)
    for name in ("public_digest","database","pair_id","manifest_digest"):
        parser.add_argument(name)
    parser.add_argument("permit",type=Path)
    parser.add_argument("signature",type=Path)
    parser.add_argument("confirm")
    a=parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM,t.alarm_handler)
    signal.alarm(600)
    try:
        result=purge(a.root,a.receipts,a.quarantine,a.ledger,a.public_key,a.public_digest,
                     a.database,a.pair_id,a.manifest_digest,a.permit,a.signature,a.confirm,dt.datetime.now(dt.timezone.utc))
        print(json.dumps(result,separators=(",",":")))
    except (t.Hold,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print("PAIR_PURGE_HOLD: preserve remaining payload and evidence; independent review required",file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
