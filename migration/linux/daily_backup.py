#!/usr/bin/env python3
"""Cooperative daily-backup dispatch kernel and redacted status. No production runner."""
import argparse
from datetime import date, datetime, timezone
import json
import os
import sys

from compose_plan import HEX, IDENTITY, Hold, exact_keys, require, unique_object
import deployment_txn as txn

STATE = "daily-backup.json"
SCHEMA = "chezhi.compose.daily-backup.v1"
FIELDS = ("schema","transaction_id","deployment_id","manifest_sha256","day_utc","phase","evidence_sha256","prior_evidence_sha256")


def validate(record):
    require(exact_keys(record,FIELDS) and record["schema"] == SCHEMA, "daily_backup_schema")
    require(txn.match(IDENTITY,record["transaction_id"]) and txn.match(IDENTITY,record["deployment_id"])
            and txn.match(HEX,record["manifest_sha256"]), "daily_backup_binding")
    day = record["day_utc"]
    try:
        require(isinstance(day,str) and date.fromisoformat(day).isoformat() == day, "daily_backup_day")
    except ValueError:
        raise Hold("daily_backup_day") from None
    phase = record["phase"]
    require(phase in ("pending","committed"), "daily_backup_phase")
    require(record["evidence_sha256"] is None if phase == "pending" else
            txn.match(HEX,record["evidence_sha256"]), "daily_backup_evidence")
    prior = record["prior_evidence_sha256"]
    require(prior is None or (txn.match(HEX,prior) and phase == "pending"),
            "daily_backup_prior_evidence")
    return record


def read_backup(directory):
    try:
        fd = os.open(STATE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as stream:
        require(txn.private_regular(os.fstat(stream.fileno())), "daily_backup_permissions")
        raw = stream.read(txn.MAX_STATE+1)
    require(len(raw) <= txn.MAX_STATE, "daily_backup_size")
    try:
        record = json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("daily_backup_json") from None
    return validate(record)


def write(journal,record):
    require(journal.live,"journal_lock_required")
    validate(record)
    try:
        txn.save_private_json(journal.directory,record,STATE)
    except BaseException:
        journal.live = False
        raise


def context(journal,binding,day):
    require(isinstance(binding,tuple) and len(binding)==3,"daily_backup_binding")
    current = journal.bound(*binding)
    require(current["phase"] == "committed" and current["operation"] in txn.RUNNING_OPERATIONS,
            "daily_backup_requires_committed_start")
    candidate = validate(dict(zip(FIELDS,(SCHEMA,*binding,day,"pending",None,None))))
    return candidate,read_backup(journal.directory)


def acknowledge(journal,pending,evidence):
    require(txn.match(HEX,evidence),"daily_backup_unconfirmed")
    require(pending["prior_evidence_sha256"] in (None,evidence),"daily_backup_same_day_changed")
    result = dict(pending,phase="committed",evidence_sha256=evidence,prior_evidence_sha256=None)
    write(journal,result)
    return result


def dispatch(journal,binding,day,apply,observe):
    """Hold the shared controller lock through execution and independent observation.
    The adapter MUST fence external workers and verify actual runtime health/identity.
    """
    candidate,old = context(journal,binding,day)
    if old is not None:
        require(old["phase"] == "committed","daily_backup_requires_reconciliation")
        require(old["deployment_id"] == candidate["deployment_id"]
                and old["manifest_sha256"] == candidate["manifest_sha256"],"daily_backup_identity_changed")
        require(old["day_utc"] <= day,"daily_backup_clock_rollback")
        if old["day_utc"] == day:
            # Same-day repeat is observation only, even after a new start.
            candidate["prior_evidence_sha256"] = old["evidence_sha256"]
            write(journal,candidate)
            return acknowledge(journal,candidate,observe(day,binding))
    write(journal,candidate)
    apply(day,binding)
    return acknowledge(journal,candidate,observe(day,binding))


def reconcile(journal,binding,day,observe):
    candidate,old = context(journal,binding,day)
    require(old is not None and old["phase"] == "pending"
            and all(old[k] == candidate[k] for k in FIELDS if k != "prior_evidence_sha256"),
            "daily_backup_pending_binding")
    # No action replay; adapter must prove the worker exited and exact pair exists.
    return acknowledge(journal,old,observe(day,binding))


def report(path,day):
    with txn.open_directory(path) as directory:
        old = read_backup(directory)
        current = txn.read_state(directory)
    state = "missing"
    if old is not None:
        if old["phase"] == "pending":
            state = "reconciliation_required"
        elif old["day_utc"] > day:
            state = "clock_hold"
        elif current is None or old["deployment_id"] != current["deployment_id"] or old["manifest_sha256"] != current["manifest_sha256"]:
            state = "identity_hold"
        elif old["day_utc"] < day:
            state = "daily_due"
        else:
            state = "recorded_today"
    return {"schema":SCHEMA,"state":state,"restore_verified":False,
            "live_integrity_verified":False,"deployment_authorized":False,"production_ready":False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=["status"])
    p.add_argument("--state-dir",required=True)
    a=p.parse_args()
    try:
        result=report(a.state_dir,datetime.now(timezone.utc).date().isoformat())
    except (Hold,OSError,ValueError):
        result={"schema":SCHEMA,"state":"hold","restore_verified":False,
                "live_integrity_verified":False,"deployment_authorized":False,"production_ready":False}
    print(json.dumps(result,separators=(",",":")))
    return 0 if result["state"]=="recorded_today" else 1


if __name__=="__main__":
    sys.exit(main())
