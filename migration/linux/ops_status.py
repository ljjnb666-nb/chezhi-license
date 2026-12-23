#!/usr/bin/env python3
"""Read-only coherent controller status; never contacts Docker or a database."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os

import daily_backup as backup
import deployment_txn as txn
from compose_plan import Hold, require

SCHEMA="chezhi.compose.ops-status.v1"


def result(state,lifecycle="unknown",daily="unknown"):
    return {"schema":SCHEMA,"state":state,"lifecycle":lifecycle,"daily_backup":daily,
            "live_health_verified":False,"live_integrity_verified":False,
            "restore_verified":False,"deployment_authorized":False,"production_ready":False}


def report(path,today,*,expected_binding=None):
    try:
        with txn.open_directory(path) as directory:
            try:
                fd=os.open(txn.LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
            except FileNotFoundError:
                # A missing lock must never be created by a status query.
                return result("uninitialized" if not os.listdir(directory) else "hold")
            try:
                require(txn.private_regular(os.fstat(fd)),"ops_lock_permissions")
                try:
                    fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
                except BlockingIOError:
                    return result("busy")
                require(os.path.samestat(os.fstat(fd),os.stat(txn.LOCK,dir_fd=directory,follow_symlinks=False)),
                        "ops_lock_replaced")
                current=txn.Journal(directory).read()
                daily=backup.read_backup(directory)
                if current is None:
                    return result("hold" if daily is not None or any(n.startswith(txn.ARCHIVE_PREFIX) for n in os.listdir(directory))
                                  else "uninitialized")
                if expected_binding is not None:
                    require((current["deployment_id"],current["manifest_sha256"])==expected_binding,
                            "ops_expected_binding")
                    require(current["phase"]=="committed" and current["operation"] in
                            (*txn.RUNNING_OPERATIONS,"stop"),"ops_expected_lifecycle")
                lifecycle=("start_recorded" if current["operation"]=="start" else
                           "stop_recorded" if current["operation"]=="stop" else
                           "install_recorded" if current["operation"]=="install_preprovisioned" else
                           "activation_recorded" if current["operation"]=="activate_upgrade" else "upgrade_recorded") if current["phase"]=="committed" else current["phase"]
                if daily is not None:
                    if not txn.backup_compatible(directory,current,daily):
                        return result("hold",lifecycle,"identity_hold")
                    if daily["day_utc"]>today:
                        return result("hold",lifecycle,"clock_hold")
                    if daily["phase"]=="pending":
                        if current["transaction_id"]!=daily["transaction_id"] or lifecycle not in ("start_recorded","install_recorded","activation_recorded"):
                            return result("hold",lifecycle,"identity_hold")
                        return result("hold",lifecycle,"reconciliation_required")
                daily_state="missing" if daily is None else ("recorded_today" if daily["day_utc"]==today else "daily_due")
                if current["phase"]=="pending":
                    return result("hold",lifecycle,daily_state)
                if lifecycle not in ("start_recorded","install_recorded","activation_recorded"):
                    return result("maintenance",lifecycle,daily_state)
                return result("recorded",lifecycle,daily_state)
            finally:
                os.close(fd)
    except (Hold,OSError,ValueError,TypeError,KeyError):
        return result("hold")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir",required=True)
    args=parser.parse_args()
    data=report(args.state_dir,datetime.now(timezone.utc).date().isoformat())
    print(json.dumps(data,separators=(",",":")))
    return 1 if data["state"] in ("hold","uninitialized") else 0


if __name__=="__main__":
    raise SystemExit(main())
