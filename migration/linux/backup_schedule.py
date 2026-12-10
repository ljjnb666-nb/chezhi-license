#!/usr/bin/env python3
"""One scheduled tick under the existing controller lock. No production adapter."""
from datetime import date

from compose_plan import Hold, require
import daily_backup as backup
from deployment_txn import RUNNING_OPERATIONS


def tick(journal, today, apply, observe):
    """At most one backup action per tick.

    A pending record is reconciled for its ORIGINAL day; a later day is
    dispatched only by a subsequent tick. Never infer successful recovery
    from worker exit alone. The observer must verify exact pair and identity.
    """
    try:
        require(isinstance(today,str) and date.fromisoformat(today).isoformat()==today,
                "schedule_invalid_day")
    except ValueError:
        raise Hold("schedule_invalid_day") from None
    current=journal.read()
    old=backup.read_backup(journal.directory)
    require(current is not None,"schedule_controller_missing")
    if old is not None:
        require(old["day_utc"] <= today,"schedule_clock_rollback")
        require(all(old[k]==current[k] for k in ("deployment_id","manifest_sha256")),
                "schedule_identity_mismatch")
    if old is not None and old["phase"]=="pending":
        binding=tuple(old[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
        require(current["transaction_id"]==binding[0],"schedule_pending_binding")
        result=backup.reconcile(journal,binding,old["day_utc"],observe)
        return {"action":"reconciled", "record":result}
    if current["phase"]!="committed" or current["operation"] not in RUNNING_OPERATIONS:
        return {"action":"maintenance_hold", "record":None}
    binding=tuple(current[k] for k in ("transaction_id","deployment_id","manifest_sha256"))
    result=backup.dispatch(journal,binding,today,apply,observe)
    return {"action":"observed" if old is not None and old["day_utc"]==today else "dispatched",
            "record":result}
