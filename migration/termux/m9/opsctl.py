#!/data/data/com.termux/files/usr/bin/python3
"""Local interactive controls. Never called by the HTTP application."""
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import uuid


def commands(home, prefix):
    return {
        "backup-now": (prefix / "bin/bash", home / ".chezhi-license-staging/managed-v1/code/supervisor.sh", "backup-now"),
        "restart-license-tunnel": (prefix / "bin/bash", home / ".cloudflared/chezhi-m84/managed-v1/tunnelctl", "restart"),
        "restart-health-monitor": (prefix / "bin/sv", "-w", "15", "restart", home / ".chezhi-r1/service"),
    }


def private_file(path, flags):
    fd = os.open(path, flags | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise PermissionError("unsafe operation file")
    return fd


def append_event(path, operation_id, action, result):
    item = {"id": operation_id, "action": action, "result": result, "uid": os.getuid(),
            "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    with os.fdopen(private_file(path, os.O_WRONLY | os.O_APPEND), "a") as log:
        log.write(json.dumps(item) + "\n")
        log.flush()
        os.fsync(log.fileno())


def execute(home, prefix, action, command_runner=subprocess.run):
    work = home / ".chezhi-m9"
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        return 3
    options = commands(home, prefix)
    if action not in options:
        return 2
    with os.fdopen(private_file(work / "operations.lock", os.O_RDWR), "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 4
        operation_id = uuid.uuid4().hex
        audit = work / "operations-audit.jsonl"
        append_event(audit, operation_id, action, "requested")
        env = {"HOME": str(home), "PREFIX": str(prefix), "PATH": str(prefix / "bin") + ":/system/bin",
               "TMPDIR": str(prefix / "tmp"), "LANG": "C", "LC_ALL": "C"}
        try:
            result = command_runner(options[action], check=False, timeout=180, stdin=subprocess.DEVNULL, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            outcome = "completed" if result.returncode == 0 else "failed"
        except subprocess.TimeoutExpired:
            outcome = "timed_out_unknown"
        except OSError:
            outcome = "failed"
        append_event(audit, operation_id, action, outcome)
        print(operation_id, outcome)
        return 0 if outcome == "completed" else 1


def main():
    os.umask(0o077)
    home = Path.home()
    prefix = Path("/data/data/com.termux/files/usr")
    if str(home) not in {"/data/data/com.termux/files/home", "/data/user/0/com.termux/files/home"}:
        return 3
    if len(sys.argv) != 2 or sys.argv[1] not in commands(home, prefix) or not sys.stdin.isatty():
        return 2
    operation = sys.argv[1]
    if input("Type the exact operation to confirm: ").strip() != operation:
        return 5
    try:
        return execute(home, prefix, operation)
    except OSError:
        print("operation unavailable; check local audit state", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
