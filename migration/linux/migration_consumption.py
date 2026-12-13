"""Experimental single-authority durable migration consumption, not a runtime fence.

An externally provisioned private directory contains a fixed lock and one
ledger for a trust domain. No initialization, reset, rollback, activation or
host effects are exposed. All contenders must share this same authority.
Copying/rolling back the directory, running a second authority, or starting
an old service outside it is NOT prevented by this local contract.
"""
from contextlib import contextmanager
import fcntl
import json
import os
import time

from compose_plan import Hold, require, exact_keys, unique_object, HEX, IDENTITY
import deployment_txn as txn
import migration_handoff_evidence as evidence
import release_trust as trust

SCHEMA = "chezhi.cloud.migration-consumption.v1"
LOCK = "migration-consumption.lock"
STATE = "migration-consumption.json"
SOURCE = ("source_host_sha256", "source_database_sha256", "signing_scope",
          "signing_public_key_sha256", "source_generation")


def _validate_source(source):
    require(exact_keys(source, SOURCE), "consumption_source_fields")
    for field in SOURCE[:-1]:
        require(evidence._nonzero(HEX, source[field]), "consumption_source_digest")
    require(type(source["source_generation"]) is int and
            0 < source["source_generation"] < 2**63-1, "consumption_source_generation")


def _validate(record, authority_id, source):
    require(exact_keys(record, ("schema", "authority_id", "source", "consumption"))
            and record["schema"] == SCHEMA, "consumption_schema")
    require(evidence._nonzero(IDENTITY, authority_id) and record["authority_id"] == authority_id,
            "consumption_authority")
    _validate_source(source)
    _validate_source(record["source"])
    require(record["source"] == source, "consumption_source_mismatch")
    entry = record["consumption"]
    if entry is not None:
        require(exact_keys(entry, ("context", "receipt_sha256", "permit_sha256", "consumed_at")),
                "consumption_entry")
        evidence._context(entry["context"])
        require(all(entry["context"][k] == source[k] for k in SOURCE), "consumption_entry_source")
        for name in ("receipt_sha256", "permit_sha256"):
            require(evidence._nonzero(HEX, entry[name]), "consumption_entry_digest")
        require(type(entry["consumed_at"]) is int and 0 < entry["consumed_at"] < 2**63,
                "consumption_entry_time")
    return record


@contextmanager
def _locked(path):
    # Missing lock is HOLD, not implicit new authority. Reuse audited private
    # directory and atomic fsync primitives, not the L2 transaction state.
    with txn.open_directory(path) as directory:
        try:
            fd = os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=directory)
        except FileNotFoundError:
            raise Hold("consumption_not_provisioned") from None
        try:
            require(txn.private_regular(os.fstat(fd)), "consumption_lock_permissions")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Hold("consumption_busy") from None
            require(os.path.samestat(os.fstat(fd), os.stat(LOCK, dir_fd=directory,
                                                         follow_symlinks=False)),
                    "consumption_lock_replaced")
            yield directory
        finally:
            os.close(fd)


def _read(directory, authority_id, source):
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
    except FileNotFoundError:
        raise Hold("consumption_missing_ledger") from None
    with os.fdopen(fd, "rb") as stream:
        require(txn.private_regular(os.fstat(stream.fileno())), "consumption_file_permissions")
        raw = stream.read(txn.MAX_STATE + 1)
    require(0 < len(raw) <= txn.MAX_STATE, "consumption_size")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise Hold("consumption_invalid_json") from None
    return _validate(record, authority_id, source)


def _report(record):
    entry = record["consumption"]
    return {"state": "consumed_hold" if entry is not None else "unconsumed_hold",
            "permit_consumed": entry is not None,
            "transaction_id": entry["context"]["transaction_id"] if entry is not None else None,
            "source_fenced": False, "target_writer_granted": False,
            "activation_authorized": False, "production_ready": False}


def observe(path, authority_id, source):
    """Observe durable intent only; never a runtime health or fencing result."""
    with _locked(path) as directory:
        record = _read(directory, authority_id, source)
        # A prior rename may be visible even if its directory fsync failed.
        # Re-establish durability before reporting it to a recovery caller.
        os.fsync(directory)
        return _report(record)


def consume(path, authority_id, source, receipt_raw, receipt_sig, receipt_key, receipt_pin,
            permit_raw, permit_sig, permit_key, permit_pin, expected,
            *, clock=lambda: int(time.time())):
    """Record a single signed intent per provisioned source generation.

    No retry performs effects. Any repeat, including a different transaction
    with fresh valid signatures, is rejected; observe is the only recovery
    path. The independently provisioned source, authority and expected
    context must not be derived from the incoming evidence.
    """
    _validate_source(source)
    evidence._context(expected)
    require(all(expected[k] == source[k] for k in SOURCE), "consumption_expected_source")
    with _locked(path) as directory:
        record = _read(directory, authority_id, source)
        require(record["consumption"] is None, "consumption_already_used")
        started = clock()
        evidence.verify(receipt_raw, receipt_sig, receipt_key, receipt_pin,
                        permit_raw, permit_sig, permit_key, permit_pin, expected, started)
        finished = clock()
        # Both payloads were strictly parsed and signature verified above.
        # No effects after the authorization window or clock rollback.
        receipt_end = json.loads(receipt_raw)["expires_at"]
        permit_end = json.loads(permit_raw)["expires_at"]
        require(type(finished) is int and started <= finished < min(receipt_end, permit_end),
                "consumption_expired_or_clock_rollback")
        record["consumption"] = {"context": dict(expected),
                                 "receipt_sha256": trust.sha(receipt_raw),
                                 "permit_sha256": trust.sha(permit_raw),
                                 "consumed_at": finished}
        _validate(record, authority_id, source)
        txn.save_private_json(directory, record, STATE)
        return _report(record)
