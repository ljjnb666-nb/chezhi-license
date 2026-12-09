#!/usr/bin/env python3
"""Real Ed25519 signature and filesystem negative cases; synthetic attestation only."""
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

os.umask(0o077)
spec = importlib.util.spec_from_file_location("retention", Path(__file__).with_name("paired-retention.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
now = dt.datetime(2026, 12, 9, 12, tzinfo=dt.timezone.utc)

def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def write(path, data):
    path.write_bytes(data)
    path.chmod(0o600)

def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()

def reject(fn):
    try:
        fn()
    except (m.transfer.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return
    raise AssertionError("unsafe retention input accepted")

with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    root, receipts, keys = (base / n for n in ("pairs", "receipts", "keys"))
    for directory in (root, receipts, keys):
        directory.mkdir(mode=0o700)
    write(root / ".daily.lock", b"")
    key, pub, wrong = (keys / n for n in ("private", "public", "wrong"))
    openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    openssl("pkey", "-in", key, "-pubout", "-out", pub)
    openssl("genpkey", "-algorithm", "ED25519", "-out", wrong)
    for file in (key, pub, wrong):
        file.chmod(0o600)
    verifier = m.ReceiptVerifier(receipts, pub, hash_bytes(pub.read_bytes()))
    reject(lambda: m.ReceiptVerifier(receipts, pub, "0" * 64))
    pairs = {}
    metas = {}
    for age in (0, 1, 6, 7, 8, 14, 15, 21, 22, 28, 29, 35, 36):
        start = now - dt.timedelta(days=age, hours=1)
        pair_id = start.strftime("%Y%m%dT%H%M%SZ") + "-0123456789abcdef"
        directory = root / pair_id
        directory.mkdir(mode=0o700)
        pairs[age] = pair_id
        files = []
        for name in m.transfer.LIMITS:
            data = (name + str(age)).encode()
            write(directory / name, data)
            files.append(dict(name=name, bytes=len(data), sha256=hash_bytes(data)))
        raw = json.dumps(dict(version=1, id=pair_id,
                              created_utc=start.isoformat().replace("+00:00", "Z"),
                              database="fixture", files=files), separators=(",", ":")).encode()
        write(directory / "manifest.json", raw)
        metas[age] = dict(schema=m.SCHEMA, pair_id=pair_id, database="fixture",
                          manifest_sha256=hash_bytes(raw), ciphertext_sha256="a"*64,
                          evidence_sha256="b"*64, verified_at=now.isoformat().replace("+00:00", "Z"),
                          postgres_major=18, restore_commit="c"*40, checks=list(m.CHECKS))

    def attest(age, overrides=None, signer=key):
        meta = dict(metas[age])
        meta.update(overrides or {})
        path = receipts / (pairs[age] + ".json")
        sig = receipts / (pairs[age] + ".sig")
        write(path, json.dumps(meta, separators=(",", ":")).encode())
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", signer, "-in", path, "-out", sig)
        sig.chmod(0o600)

    def run():
        return m.plan(root, verifier, "fixture", now)

    for age in (0, 7, 8, 14, 15, 21, 22, 28, 29, 35):
        attest(age)
    attest(36, {"verified_at": (now - dt.timedelta(days=31)).isoformat().replace("+00:00", "Z")})
    before = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    result = run()
    assert result["deletion_authorized"] is False and result["mode"] == "read_only"
    rows = {x["age_days"]: x for x in result["pairs"]}
    assert all(rows[a]["action"] == "KEEP_POLICY" for a in (0, 1, 6, 7, 14, 21, 28))
    assert all(rows[a]["action"] == "REVIEW_RETIREMENT" for a in (8, 15, 22, 29, 35))
    assert rows[36]["action"] == "KEEP_UNVERIFIED" and rows[36]["receipt"] == "stale"
    assert result["review_count"] == 5
    # Wrong signed data, signer, incomplete check list, future receipt.
    for change in (
        {"manifest_sha256": "0"*64},
        {"pair_id": pairs[15]},
        {"database": "foreign"},
        {"checks": list(m.CHECKS[:-1])},
        {"verified_at": (now + dt.timedelta(days=1)).isoformat().replace("+00:00", "Z")},
    ):
        attest(8, change)
        reject(run)
    attest(8, signer=wrong)
    reject(run)
    attest(8)
    receipt = receipts / (pairs[8] + ".json")
    write(receipt, receipt.read_bytes() + b"\n")
    reject(run)
    attest(8)
    sig = receipts / (pairs[8] + ".sig")
    sig.unlink()
    reject(run)
    receipt.unlink()
    assert next(x for x in run()["pairs"] if x["age_days"] == 8)["action"] == "KEEP_UNVERIFIED"
    attest(8)
    path = root / pairs[8] / "vault.archive"
    original = path.read_bytes()
    write(path, b"damaged")
    reject(run)
    write(path, original)
    with open(root / ".daily.lock", "rb") as lock:
        m.fcntl.flock(lock, m.fcntl.LOCK_EX | m.fcntl.LOCK_NB)
        reject(run)
    partial = root / ".partial-fixture"
    partial.mkdir(mode=0o700)
    reject(run)
    partial.rmdir()
    reject(lambda: m.plan(root, verifier, "fixture", now - dt.timedelta(days=1)))
    # Only the most recent signed pair is older than all weekly buckets:
    # protect it even though another unverified local pair is newer.
    for age in (0, 7, 8, 14, 15, 21, 22, 28, 29):
        for suffix in (".json", ".sig"):
            (receipts / (pairs[age] + suffix)).unlink()
    assert next(x for x in run()["pairs"] if x["age_days"] == 35)["action"] == "KEEP_POLICY"
    after = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert before == after

    # Real signatures; synthetic backup data. Reversible retirement and
    # interruption after the pair rename and after one inbox metadata unlink.
    spec = importlib.util.spec_from_file_location("retire", Path(__file__).with_name("paired-retire.py"))
    retire = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(retire)
    quarantine = base / "retired"
    quarantine.mkdir(mode=0o700)
    for age in (0, 7, 8, 14, 15):
        attest(age)
    def move(age, **overrides):
        options = dict(root=root, receipts=receipts, quarantine=quarantine, public_key=pub,
                       public_digest=hash_bytes(pub.read_bytes()), database="fixture", pair_id=pairs[age],
                       expected_manifest=metas[age]["manifest_sha256"], confirm=retire.CONFIRM, now=now)
        return retire.retire(**(options | overrides))
    # Imported modules have distinct Hold classes; check the new module directly.
    def refuse(fn):
        try:
            fn()
        except (retire.t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            return
        raise AssertionError("unsafe retirement accepted")
    refuse(lambda: move(0))
    refuse(lambda: move(7))
    refuse(lambda: move(36))
    refuse(lambda: move(8, confirm=""))
    refuse(lambda: move(8, expected_manifest="0"*64))
    # Inject a failure precisely after atomic move. All backup bytes and
    # receipt copies must survive; the next invocation completes metadata.
    original_publish = retire.t.publish_dir
    def interrupted(src, dst):
        original_publish(src, dst)
        if src == root / pairs[8]:
            raise OSError("synthetic post-rename interruption")
    retire.t.publish_dir = interrupted
    try:
        refuse(lambda: move(8))
    finally:
        retire.t.publish_dir = original_publish
    entry = quarantine / pairs[8]
    assert not (root / pairs[8]).exists() and (entry / pairs[8]).is_dir()
    assert (receipts / (pairs[8]+".json")).exists()
    # Another retirement must not skip the unresolved metadata handoff.
    refuse(lambda: move(15))
    (receipts / (pairs[8]+".json")).unlink()
    result = move(8)
    assert result["status"] == "retired_preserved" and result["backup_erased"] is False
    assert result["purge_authorized"] is False and move(8) == result
    for name in ("manifest.json","database.dump","vault.archive"):
        assert (entry / pairs[8] / name).read_bytes() == before[pairs[8]+"/"+name]
    assert not (receipts / (pairs[8]+".sig")).exists()
    assert (entry / (pairs[8]+".json")).exists() and (entry / (pairs[8]+".sig")).exists()
    assert next(x for x in run()["pairs"] if x["age_days"] == 15)["action"] == "REVIEW_RETIREMENT"
    assert move(15)["backup_erased"] is False
    assert (root / pairs[0]).exists() and (root / pairs[7]).exists()
    print("PASS PAIRED_RETIREMENT real signatures, locked policy recheck, atomic reversible move, post-rename and partial inbox interruption recovery, no backup erasure")

    # Explicit one-pair payload purge, only inside the disposable fixture.
    spec=importlib.util.spec_from_file_location("purge",Path(__file__).with_name("paired-purge.py"))
    purge=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(purge)
    ledger,permits=base/"purge-ledger",base/"permits"
    for d in (ledger,permits):
        d.mkdir(mode=0o700)
    permit,sig=permits/"permit.json",permits/"permit.sig"
    target=pairs[8]
    receipt_raw=(quarantine/target/(target+".json")).read_bytes()
    claims={"schema":purge.SCHEMA,"pair_id":target,"database":"fixture",
            "manifest_sha256":metas[8]["manifest_sha256"],"receipt_sha256":hash_bytes(receipt_raw),
            "ciphertext_sha256":metas[8]["ciphertext_sha256"],"verified_at":now.isoformat().replace("+00:00","Z"),
            "expires_at":(now+dt.timedelta(hours=1)).isoformat().replace("+00:00","Z"),
            "checks":purge.CHECKS,"confirmation":purge.CONFIRM}
    def sign_permit(overrides=None,signer=key):
        write(permit,json.dumps(claims|(overrides or {}),separators=(",",":")).encode())
        openssl("pkeyutl","-sign","-rawin","-inkey",signer,"-in",permit,"-out",sig)
        sig.chmod(0o600)
    def erase(**overrides):
        args=dict(root=root,receipts=receipts,quarantine=quarantine,ledger=ledger,public_key=pub,
                  public_digest=hash_bytes(pub.read_bytes()),database="fixture",pair_id=target,
                  manifest_digest=metas[8]["manifest_sha256"],permit_file=permit,signature_file=sig,
                  confirm=purge.CONFIRM,now=now)
        return purge.purge(**(args|overrides))
    def deny(fn):
        try:
            fn()
        except (purge.t.Hold,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
            return
        raise AssertionError("unsafe purge accepted")
    sign_permit()
    deny(lambda:erase(confirm=""))
    deny(lambda:erase(now=now+dt.timedelta(hours=2)))
    deny(lambda:erase(pair_id=pairs[0],manifest_digest=metas[0]["manifest_sha256"]))
    for change in ({"receipt_sha256":"0"*64},{"ciphertext_sha256":"0"*64},{"checks":purge.CHECKS[:-1]},
                   {"expires_at":(now+dt.timedelta(days=2)).isoformat().replace("+00:00","Z")}):
        sign_permit(change)
        deny(erase)
    sign_permit(signer=wrong)
    deny(erase)
    sign_permit()
    assert (quarantine/target/target/"database.dump").exists() and not list(ledger.iterdir())
    original_unlink=purge.unlink_payload
    def interrupted_unlink(path):
        original_unlink(path)
        if path.name=="database.dump":
            raise OSError("fixture interruption after first payload unlink")
    purge.unlink_payload=interrupted_unlink
    try:
        deny(erase)
    finally:
        purge.unlink_payload=original_unlink
    partial=ledger/target/"retired"/target
    assert not (partial/"database.dump").exists() and (partial/"vault.archive").exists()
    assert (partial/"manifest.json").exists()
    result=erase()
    assert result["payload_removed"] is True and erase()==result
    assert result["logical_bytes"]==len(before[target+"/database.dump"])+len(before[target+"/vault.archive"])
    assert {x.name for x in partial.iterdir()}=={"manifest.json"}
    assert (ledger/target/"retired"/(target+".json")).read_bytes()==receipt_raw
    assert (ledger/target/"permit.sig").exists() and (ledger/target/"result.json").exists()
    assert (quarantine/pairs[15]/pairs[15]/"database.dump").exists()
    assert (root/pairs[0]/"database.dump").exists() and (root/pairs[7]/"database.dump").exists()
    print("PASS PAIRED_PURGE signed short-lived permit, active anchor, exact one-pair payload cleanup, interruption and audit evidence preservation (synthetic only)")


print("PASS PAIRED_RETENTION real Ed25519 signatures, 7-day/4-week buckets, newest anchor, stale/missing receipt preservation, tamper/lock/partial/clock denial, unchanged backup files")
