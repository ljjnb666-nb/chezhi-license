#!/usr/bin/env python3
"""Independent verifier's manual-attestation receipt publisher.

Requires a freshly reviewed actual rehearsal report, pinned report/binary/
ciphertext/manifest hashes, a fresh authenticated age receive of the exact
off-device ciphertext, and explicit independent human attestations. This
tool authenticates the operator's statement; cannot prove human observations
or physical independence. Never run on the backup source device. Never
copies signing or recovery keys to the phone or authorizes deletion.
"""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_retention", Path(__file__).with_name("paired-retention.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
t = r.transfer
require = t.require

REHEARSAL_CHECKS = {
    "native_database_restore", "ordinary_data_and_sequences_equal",
    "deployment_identity_and_grants", "vault_restore_and_authentication",
    "expected_inventory_equality",
}
MANUAL_CHECKS = [
    "off_device_ciphertext_durable",
    "trusted_pair_digests_independent_custody",
    "authorization_and_reveal",
    "independent_key_custody",
]
CONFIRM = "I_INDEPENDENTLY_VERIFIED_ALL_PENDING_CHECKS"
REVIEW_MAX_AGE = dt.timedelta(hours=24)

def validate_rehearsal(raw, pair, database, manifest_digest, binary_digest, now):
    for value in (manifest_digest, binary_digest):
        t.digest_ok(value)
    require(t.ID.fullmatch(pair))
    evidence = json.loads(raw, object_pairs_hook=t.unique_object)
    require(isinstance(evidence, dict) and set(evidence) == {
        "schema", "pair_id", "database", "manifest_sha256", "server_binary_sha256",
        "postgres_major", "ordinary_tables", "ordinary_rows", "verified_at",
        "checks", "pending", "full_recovery_receipt", "deletion_authorized",
    })
    require(evidence["schema"] == "chezhi.pair.rehearsal-evidence.v1")
    require(evidence["pair_id"] == pair and evidence["database"] == database)
    require(evidence["manifest_sha256"] == manifest_digest and evidence["server_binary_sha256"] == binary_digest)
    require(type(evidence["postgres_major"]) is int and evidence["postgres_major"] == 18)
    require(type(evidence["ordinary_tables"]) is int and 4 <= evidence["ordinary_tables"] <= 1024)
    require(type(evidence["ordinary_rows"]) is int and 0 <= evidence["ordinary_rows"] <= 2_000_000)
    require(isinstance(evidence["checks"], dict) and set(evidence["checks"]) == REHEARSAL_CHECKS)
    require(all(v is True for v in evidence["checks"].values()))
    require(evidence["pending"] == MANUAL_CHECKS)
    require(evidence["full_recovery_receipt"] is False and evidence["deletion_authorized"] is False)
    verified = r.utc(evidence["verified_at"])
    require(r.stamp(pair) <= verified <= now and now - verified <= REVIEW_MAX_AGE)
    return evidence

def validate_review(raw, pair, database, manifest_digest, ciphertext_digest, report_digest, verified, now):
    review = json.loads(raw, object_pairs_hook=t.unique_object)
    require(isinstance(review, dict) and set(review) == {
        "schema", "pair_id", "database", "manifest_sha256", "ciphertext_sha256",
        "rehearsal_sha256", "verified_at", "checks", "confirmation",
    })
    require(review["schema"] == "chezhi.pair.independent-review.v1" and review["pair_id"] == pair)
    require(review["database"] == database and review["manifest_sha256"] == manifest_digest)
    require(review["ciphertext_sha256"] == ciphertext_digest and review["rehearsal_sha256"] == report_digest)
    require(review["checks"] == MANUAL_CHECKS and review["confirmation"] == CONFIRM)
    reviewed = r.utc(review["verified_at"])
    require(verified <= reviewed <= now and now - reviewed <= REVIEW_MAX_AGE)
    return review

def publish_receipt(pair, database, ciphertext, identity, out, signing_key, public_key,
                    public_digest, manifest_digest, ciphertext_digest, binary_digest,
                    restore_commit, report, report_digest, review, review_digest,
                    confirm, now):
    require(confirm == CONFIRM)
    require(os.geteuid() != 0)
    require(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", database))
    require(re.fullmatch(r"[0-9a-f]{40}", restore_commit))
    for digest in (public_digest, manifest_digest, ciphertext_digest, binary_digest, report_digest, review_digest):
        t.digest_ok(digest)
    for folder in (out, signing_key.parent, public_key.parent, identity.parent, ciphertext.parent,
                   report.parent, review.parent):
        t.private_dir(folder)
    require(out.resolve() not in {signing_key.parent.resolve(), identity.parent.resolve(),
                                 ciphertext.parent.resolve(), report.parent.resolve(), review.parent.resolve()})
    require(signing_key.resolve() != identity.resolve() and signing_key.resolve() != public_key.resolve())
    require(t.ID.fullmatch(pair) and not os.path.lexists(out / pair))
    raw_report = r.read_private(report, 8192)
    raw_review = r.read_private(review, 8192)
    require(t.sha(raw_report) == report_digest and t.sha(raw_review) == review_digest)
    evidence = validate_rehearsal(raw_report, pair, database, manifest_digest, binary_digest, now)
    validate_review(raw_review, pair, database, manifest_digest, ciphertext_digest,
                    report_digest, r.utc(evidence["verified_at"]), now)
    # Verify ciphertext in private receiver custody now, not just a digest
    # recorded in yesterday's report. fsync establishes local durability only;
    # physical independence remains the operator's explicit attestation.
    with t.input_file(ciphertext, t.MAX_WIRE) as (stream, _):
        require(t.hash_stream(stream) == ciphertext_digest)
        os.fsync(stream.fileno())
    t.sync_dir(ciphertext.parent)
    # Re-authenticate and decode the exact encrypted pair. The temporary
    # received pair is private and is removed, not retained as another copy.
    with tempfile.TemporaryDirectory(prefix=".receipt-receive-", dir=out) as tmp:
        folder = Path(tmp)
        t.receive_pair(ciphertext, identity, folder, pair, ciphertext_digest, manifest_digest)
        meta = t.manifest(r.read_private(folder / pair / "manifest.json", 8192), pair, manifest_digest)
        require(meta["database"] == database)
        require(r.utc(meta["created_utc"]) <= r.utc(evidence["verified_at"]))
    pub = r.read_private(public_key, 4096)
    require(t.sha(pub) == public_digest)
    # No secret material in the published package. Store the exact report and
    # manual review together with a digest-bound canonical evidence envelope.
    with tempfile.TemporaryDirectory(prefix=".receipt-publish-", dir=out) as tmp:
        stage = Path(tmp) / "receipt"
        stage.mkdir(mode=0o700)
        evidence_bundle = json.dumps({
            "schema": "chezhi.pair.receipt-evidence.v1",
            "rehearsal_sha256": report_digest, "review_sha256": review_digest,
            "manifest_sha256": manifest_digest, "ciphertext_sha256": ciphertext_digest,
            "restore_commit": restore_commit,
        }, separators=(",", ":")).encode()
        receipt = json.dumps({
            "schema": r.SCHEMA, "pair_id": pair, "database": database,
            "manifest_sha256": manifest_digest, "ciphertext_sha256": ciphertext_digest,
            "evidence_sha256": t.sha(evidence_bundle),
            "verified_at": now.isoformat().replace("+00:00", "Z"),
            "postgres_major": 18, "restore_commit": restore_commit,
            "checks": list(r.CHECKS),
        }, separators=(",", ":")).encode()
        for name, data in ((pair + ".json", receipt), ("evidence.json", evidence_bundle),
                           ("rehearsal.json", raw_report), ("review.json", raw_review)):
            with t.output_file(stage / name) as dst:
                dst.write(data)
        # Access signing key through an already checked descriptor. Never copy
        # its bytes into the package. Pin the independent verifier's public key.
        with t.input_file(signing_key, 65536) as (key, _):
            keypath = "/proc/self/fd/" + str(key.fileno())
            der = subprocess.run(["openssl", "pkey", "-in", keypath, "-pubout", "-outform", "DER"],
                                 pass_fds=(key.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, check=True, timeout=10).stdout
            require(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")))
            key.seek(0)
            sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", keypath,
                                  "-in", str(stage / (pair + ".json"))],
                                 pass_fds=(key.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, check=True, timeout=10).stdout
        require(len(sig) == 64)
        with t.output_file(stage / (pair + ".sig")) as dst:
            dst.write(sig)
        # Independently verify the exact published receipt using the same
        # phone-side verifier; a different signer must never be accepted.
        verifier = r.ReceiptVerifier(stage, public_key, public_digest)
        record = {"id": pair, "manifest_sha256": manifest_digest,
                  "completed": r.utc(meta["created_utc"])}
        require(verifier.verify(record, database, now) == "attested")
        t.sync_dir(stage)
        t.publish_dir(stage, out / pair)
    return t.sha(receipt)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", required=True)
    parser.add_argument("--database", required=True)
    for name in ("ciphertext", "identity", "out", "signing-key", "public-key", "report", "review"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("public-sha256", "manifest-sha256", "ciphertext-sha256", "binary-sha256",
                 "restore-commit", "report-sha256", "review-sha256", "confirm"):
        parser.add_argument("--" + name, required=True)
    a = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGALRM, t.alarm_handler)
    signal.alarm(600)
    try:
        digest = publish_receipt(a.pair, a.database, a.ciphertext, a.identity, a.out, a.signing_key,
                                 a.public_key, a.public_sha256, a.manifest_sha256, a.ciphertext_sha256,
                                 a.binary_sha256, a.restore_commit, a.report, a.report_sha256,
                                 a.review, a.review_sha256, a.confirm, dt.datetime.now(dt.timezone.utc))
        print("PAIR_INDEPENDENT_ATTESTATION_PUBLISHED sha256=" + digest + " deletion_authorized=false")
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_RECEIPT_HOLD: preserve all backups; review evidence and independent key custody", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
