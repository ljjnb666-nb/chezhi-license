#!/usr/bin/env python3
"""Hosted CI only: exercise the shared backup controller against real PG18."""
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

from compose_plan import Hold, require
from compose_lifecycle_fixture import Fixture, verify_install_lineage
from deployment_txn import locked
import daily_backup
import backup_schedule

# Executed in a networkless, read-only probe as the backup file owner.
# The manifest hash is local integrity evidence, not independent trust.
OBSERVER = r"""
import datetime, hashlib, importlib.util, os, pathlib, re, stat, sys
spec=importlib.util.spec_from_file_location("transfer","/app/migration/termux/paired-transfer.py")
t=importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
root=pathlib.Path("/pairs")
t.private_dir(root)
day=sys.argv[1].replace("-","")
names=[]
for p in root.iterdir():
    if p.name==".daily.lock":
        info=p.lstat()
        t.require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and
                  info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600)
        continue
    t.require(t.ID.fullmatch(p.name) and p.name[:8]<=day)
    t.private_dir(p)
    names.append(p.name)
t.require(len(names)<=35 and len({n[:8] for n in names})==len(names))
today=[n for n in names if n[:8]==day]
t.require(len(today)==1)
pair=root/today[0]
t.require({p.name for p in pair.iterdir()}=={"manifest.json",*t.LIMITS})
with t.input_file(pair/"manifest.json",8192) as (stream,size):
    raw=t.exact(stream,size)
    t.require(not stream.read(1))
digest=hashlib.sha256(raw).hexdigest()
meta=t.manifest(raw,pair.name,digest)
t.require(meta["database"]=="chezhi")
for row in meta["files"]:
    with t.input_file(pair/row["name"],t.LIMITS[row["name"]]) as (stream,size):
        t.require(size==row["bytes"] and t.hash_stream(stream)==row["sha256"])
print(digest)
"""


def main(root):
    fixture=Fixture(root)
    worker=fixture.project+"-daily-worker"
    image=fixture.run(["image","inspect","--format","{{.Id}}","chezhi-l2-paired-backup:ci"])
    probe=fixture.run(["image","inspect","--format","{{.Id}}","chezhi-l2-paired-rehearsal:ci"])
    require(all(re.fullmatch(r"sha256:[0-9a-f]{64}",i) for i in (image,probe)),"daily_fixture_images")
    def absent():
        return fixture.run(["ps","-aq","--filter","name=^/"+worker+"$"])==""
    def healthy():
        return fixture.all_running(fixture.ids) and fixture.database_identity()==fixture.system_id and fixture.origin_ready()
    common=["run","--rm","--pull","never","--read-only","--cap-drop","ALL",
            "--security-opt","no-new-privileges","--pids-limit","64",
            "--tmpfs","/var/lib/postgresql:rw,noexec,nosuid,nodev,size=1m"]
    commands=[]
    def apply(day,binding):
        require(absent() and healthy(),"daily_fixture_not_ready")
        require(datetime.now(timezone.utc).date().isoformat()==day,"daily_fixture_day_changed")
        args=common+["--name",worker,"--network","container:"+fixture.ids["postgres"],"--memory","256m",
                     "--mount",f"type=bind,src={root/'m14-input'},dst=/backup-input,readonly",
                     "--mount",f"type=bind,src={root/'m14-output'},dst=/pairs",
                     "--env","CHEZHI_MODE=server","--env","CHEZHI_CARD_RECOVERY=production",
                     "--env","CHEZHI_DATABASE_URL_FILE=/backup-input/migration-url",
                     "--env","CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/backup-input/active",
                     image,"db-card-recovery-pair-daily","chezhi","/pairs","/usr/local/bin/pg_dump",
                     "/usr/local/bin/pg_restore","/backup-input/pgpass"]
        for expected in ("PAIRED_DAILY_CREATED restore_verified=false","PAIRED_DAILY_ALREADY_VERIFIED restore_verified=false"):
            require(absent(),"daily_fixture_worker_present")
            out=fixture.run(args,timeout=260)
            require(expected in out.splitlines(),"daily_fixture_unexpected_result")
            commands.append(expected)
    def observe(day,binding):
        if not absent() or not healthy():
            return None
        out=fixture.run(common+["--network","none","--memory","96m","--user","65535:65535",
                                "--mount",f"type=bind,src={root/'m14-output'},dst=/pairs,readonly",
                                "--entrypoint","python3",probe,"-c",OBSERVER,day],
                        timeout=45,allow_failure=True)
        return out if out and re.fullmatch(r"[0-9a-f]{64}",out) and absent() and healthy() else None

    day=datetime.now(timezone.utc).date().isoformat()
    controller=str(root/"controller")
    with locked(controller) as journal:
        verify_install_lineage(fixture,journal)
        current=journal.read()
        require(current is not None,"daily_fixture_controller_missing")
        binding=(current["transaction_id"],fixture.deployment_id,fixture.manifest)
        def lost_ack(day,binding):
            apply(day,binding)
            raise InterruptedError("fixture lost backup acknowledgement")
        try:
            backup_schedule.tick(journal,day,lost_ack,observe)
        except InterruptedError:
            require(daily_backup.read_backup(journal.directory)["phase"]=="pending","daily_fixture_pending_missing")
        else:
            raise Hold("daily_fixture_interrupt_missing")
    # Reopen the exact controller as a later scheduled invocation would do.
    with locked(controller) as journal:
        verify_install_lineage(fixture,journal)
        def deny_apply(*_):
            raise AssertionError("pending backup replayed")
        first=backup_schedule.tick(journal,day,deny_apply,observe)
        require(first["action"]=="reconciled" and first["record"]["phase"]=="committed","daily_fixture_reconcile")
        second=backup_schedule.tick(journal,day,deny_apply,observe)
        require(second["action"]=="observed" and second["record"]==first["record"]
                and len(commands)==2,"daily_fixture_repeat_replayed")
    print("compose_m14_scheduled_pending_reconcile PASS",flush=True)
    require(daily_backup.report(controller,day)["state"]=="recorded_today","daily_fixture_status")
    print("compose_m14_shared_controller_daily_dispatch PASS",flush=True)


if __name__=="__main__":
    try:
        require(len(sys.argv)==2,"daily_fixture_root")
        main(Path(sys.argv[1]))
    except (Hold,OSError,ValueError,KeyError,TypeError):
        print("compose_m14_shared_controller_daily_dispatch HOLD",file=sys.stderr)
        sys.exit(1)
