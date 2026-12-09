#!/data/data/com.termux/files/usr/bin/python3
"""Read fixed local sources and publish an allowlisted view for the Go server."""

import concurrent.futures
import datetime as dt
import fcntl
import hashlib
import itertools
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

UTC = dt.timezone.utc
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()/-]{0,63}")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
LINE_DATE = re.compile(r"\b(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\b")
EVENTS = (
    ("recovered", "Registered tunnel connection"),
    ("disconnected", "Connection terminated"),
    ("dns", "Failed to refresh DNS"),
    ("tls", "x509:"),
    ("network", "network is unreachable"),
)
R2_STATES = {
    "ready", "disabled", "stopped", "supervisor_unavailable", "process_changed",
    "probe_unavailable", "local_dependency_failed", "waiting_for_network",
    "waiting_for_connector", "escalate", "backoff", "eligible", "maintenance_locked",
    "state_changed", "restart_requested", "restart_failed",
}


def utc(timestamp=None):
    value = dt.datetime.now(UTC) if timestamp is None else dt.datetime.fromtimestamp(timestamp, UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def run(*args, timeout=3, payload=None):
    try:
        return subprocess.run(args, input=payload, stdin=subprocess.DEVNULL if payload is None else None,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def bounded(path, limit=65536, private=False):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or (private and info.st_mode & 0o077):
                return b""
            data = stream.read(limit + 1)
            return data if len(data) <= limit else b""
    except OSError:
        return b""


def read_json(path):
    try:
        data = json.loads(bounded(path, private=True))
        return data if isinstance(data, dict) else {}
    except (ValueError, UnicodeError):
        return {}


def integer(value, low, high):
    return value if type(value) is int and low <= value <= high else None


def timestamp(raw):
    try:
        return dt.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except (ValueError, TypeError):
        return None


def fresh(raw, age):
    value = timestamp(raw)
    return value and -5 <= (dt.datetime.now(UTC) - value).total_seconds() <= age


def property_value(name):
    result = run("getprop", name)
    value = result.stdout.decode("ascii", "ignore").strip() if result and result.returncode == 0 else ""
    return value if LABEL.fullmatch(value) else None


def process_info(paths):
    names = {}
    markers = dict(paths)
    for entry in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            command = entry.read_bytes()[:4096].split(b"\x00")
            hit = next((path for path in markers if os.fsencode(path) in command), None)
            if hit is None:
                continue
            text = entry.with_name("stat").read_text().rsplit(")", 1)[1].split()
            age = time.clock_gettime(time.CLOCK_BOOTTIME) - int(text[19]) / os.sysconf("SC_CLK_TCK")
            names[markers[hit]] = {"age": int(age), "status": "running"}
        except (OSError, ValueError, IndexError):
            continue
    return names


def hardware(root):
    memory = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            field, _, value = line.partition(":")
            if field in ("MemTotal", "MemAvailable"):
                memory[field] = int(value.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        disk = os.statvfs(root)
        capacity = {"diskTotal": disk.f_frsize * disk.f_blocks,
                    "diskAvailable": disk.f_frsize * disk.f_bavail}
    except OSError:
        capacity = {}
    battery = {}
    result = run("termux-battery-status", timeout=4)
    if result and result.returncode == 0 and len(result.stdout) < 4096:
        try:
            raw = json.loads(result.stdout)
            level = integer(raw.get("percentage"), 0, 100)
            temp = raw.get("temperature")
            power = raw.get("plugged")
            battery = {"battery": level, "temperature": round(10 * temp) if
                       type(temp) in (int, float) and -40 <= temp <= 100 else None,
                       "charging": None if power not in ("PLUGGED_AC", "PLUGGED_USB",
                                                         "PLUGGED_WIRELESS", "UNPLUGGED") else power != "UNPLUGGED"}
        except (TypeError, ValueError, AttributeError):
            pass
    cpu = property_value("ro.soc.model") or property_value("ro.board.platform") or os.uname().machine
    system = property_value("hw_sc.build.platform.version") or property_value("ro.build.version.release")
    return {"model": property_value("ro.product.model"), "system": system, "cpu": cpu,
            "memoryTotal": memory.get("MemTotal"), "memoryAvailable": memory.get("MemAvailable"),
            "uptime": int(time.clock_gettime(time.CLOCK_BOOTTIME)), **capacity, **battery}


def cpu_ticks():
    try:
        with Path("/proc/stat").open() as source:
            data = [int(item) for item in source.readline().split()[1:9]]
        return (sum(data), data[3] + data[4])
    except (OSError, ValueError, IndexError):
        return None


def read_r2(home):
    raw = read_json(home / ".chezhi-r2/health.json")
    boot = bounded("/proc/sys/kernel/random/boot_id").decode("ascii", "ignore").strip()
    now = time.clock_gettime(time.CLOCK_BOOTTIME)
    sample = raw.get("boottime")
    usable = (raw.get("schema") == "chezhi.health.v1" and raw.get("monitor") == "fresh" and
              raw.get("boot") == boot and boot and type(sample) in (int, float) and 0 <= now - sample <= 100)
    return raw if usable else {}


def mapping(value, key):
    nested = value.get(key)
    return nested if isinstance(nested, dict) else {}


def metric(port):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/metrics", timeout=2) as resp:
            # Only the explicitly named gauge crosses the snapshot boundary.
            data = resp.read(512 * 1024)
        match = re.search(rb"(?m)^cloudflared_tunnel_ha_connections ([0-9]{1,6})\r?$", data)
        return int(match[1]) if match else None
    except (OSError, ValueError):
        return None


def summarize_logs(folder, service):
    result = []
    earliest = None
    if folder.is_symlink():
        return result, earliest
    rotated = sorted(folder.glob("@*.s"), reverse=True)[:5]
    for path in [folder / "current", *rotated]:
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as data:
                info = os.fstat(data.fileno())
                if not stat.S_ISREG(info.st_mode):
                    continue
                data.seek(max(info.st_size - 128 * 1024, 0))
                chunk = data.read(128 * 1024).decode("utf-8", "replace")
        except OSError:
            continue
        for line in chunk.splitlines():
            date = LINE_DATE.search(line)
            when = timestamp(date[1]) if date else None
            if when is None or (dt.datetime.now(UTC) - when).total_seconds() < 0:
                continue
            if earliest is None or date[1] < earliest:
                earliest = date[1]
            for kind, marker in EVENTS:
                if marker in line:
                    result.append({"at": date[1], "service": service, "kind": kind})
                    break
    return result, earliest


def local_cert(path):
    if not path.is_file() or path.is_symlink():
        return None
    result = run("openssl", "x509", "-in", str(path), "-noout", "-enddate")
    if result and result.returncode == 0:
        try:
            return utc(ssl.cert_time_to_seconds(result.stdout.decode("ascii").strip().split("=", 1)[1]))
        except (ValueError, IndexError):
            pass
    return None


def public_cert(host):
    result = run("openssl", "s_client", "-connect", host + ":443", "-servername", host,
                 "-verify_hostname", host, "-verify_return_error", "-showcerts", timeout=5)
    if not result or result.returncode != 0:
        return None
    pem = re.search(rb"-----BEGIN CERTIFICATE-----[\r\nA-Za-z0-9+/=]{64,8192}-----END CERTIFICATE-----", result.stdout)
    if not pem:
        return None
    decoded = run("openssl", "x509", "-noout", "-enddate", payload=pem[0] + b"\n")
    if decoded and decoded.returncode == 0:
        try:
            return utc(ssl.cert_time_to_seconds(decoded.stdout.decode("ascii").strip().split("=", 1)[1]))
        except (ValueError, IndexError):
            pass
    return None


def paired_backup_info(home, work):
    root = home / ".chezhi-license-staging"
    marker = root / "card-recovery-enabled"
    pairs = root / "managed-pairs"
    if not os.path.lexists(marker) and not os.path.lexists(pairs):
        return "ordinary", {}
    try:
        info = marker.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_uid != os.geteuid() or info.st_nlink != 1 or
                bounded(marker, 11, private=True) != b"production\n"):
            return "hold", {}
    except OSError:
        return "hold", {}
    path = work / "paired-status.json"
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_size > 8192):
            return "paired", {}
    except OSError:
        return "paired", {}
    data = read_json(path)
    if data.get("schema") != "chezhi.pair.ops.v1":
        return "paired", {}
    # Producer timestamp is independent of M9 sampling. Never refresh it.
    def safe_stamp(value):
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if isinstance(value, str) and value.endswith("Z") and parsed.utcoffset() == dt.timedelta(0):
                return value
        except (AttributeError, TypeError, ValueError):
            pass
        return None
    sample = {"schema": "chezhi.pair.ops.v1", "sampled_at": safe_stamp(data.get("sampled_at")),
              "state": data.get("state") if data.get("state") in ("verified", "empty", "hold") else "hold"}
    if sample["state"] == "hold":
        return "paired", sample
    sample.update(latest_at=safe_stamp(data.get("latest_at")),
                  receipt_state=data.get("receipt_state") if data.get("receipt_state") in ("verified", "unconfigured") else None)
    for key, limit in (("count",35),("logical_bytes",35*(550<<20)),("free_bytes",1<<50),
                       ("capacity_bytes",1<<50),("attested",35),("stale",35),("missing",35),("retirement_review",35)):
        sample[key] = integer(data.get(key),0,limit)
    return "paired", sample


def backup_info(home, work, cached):
    parent = home / ".chezhi-license-staging/managed-daily"
    out = {}
    control = home / ".chezhi-license-staging/managed-v1/code/managed-backup.sh"
    if re.search(rb'while \[ "\$\{#dirs\[@\]\}" -gt 7 \];', bounded(control)):
        out["retention"] = 7
    restore = read_json(work / "restore-evidence.json")
    restore_time = timestamp(restore.get("at"))
    if (restore.get("schema") == "chezhi.restore.v1" and restore.get("state") in ("pass", "fail") and
            restore.get("kind") == "isolated_postgresql_restore" and restore_time and restore_time <= dt.datetime.now(UTC) and
            isinstance(restore.get("archive_sha256"), str) and re.fullmatch("[0-9a-f]{64}", restore["archive_sha256"])):
        out.update(restore=restore["state"], restore_at=restore["at"])
    if parent.is_symlink() or not parent.is_dir():
        return out
    for entry in sorted(parent.iterdir(), reverse=True):
        if not DATE.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        archive = entry / "database.dump"
        try:
            info = archive.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        out.update(at=utc(info.st_mtime), bytes=info.st_size)
        manifest = bounded(entry / "SHA256SUMS", 256)
        match = re.fullmatch(rb"([0-9a-f]{64})  database\.dump\n", manifest)
        signature = (entry.name, info.st_ino, info.st_size, info.st_mtime_ns, manifest)
        if cached and cached[0] == signature and time.monotonic() - cached[1] < 900:
            out.update(cached[2])
            return out
        verification = {"checksum": "fail"} if not match else {}
        if match and info.st_size <= 256 * 1024 * 1024:
            try:
                with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
                    before = os.fstat(source.fileno())
                    valid = (before.st_ino == info.st_ino and stat.S_ISREG(before.st_mode) and
                             hashlib.file_digest(source, "sha256").hexdigest() == match[1].decode("ascii"))
                verification["checksum"] = "pass" if valid else "fail"
                if valid:
                    check = run("pg_restore", "--exit-on-error", "--file=/dev/null", str(archive), timeout=8)
                    verification["decode"] = "pass" if check and check.returncode == 0 else "fail"
                current = archive.lstat()
                if (current.st_ino, current.st_size, current.st_mtime_ns) != (info.st_ino, info.st_size, info.st_mtime_ns):
                    verification = {}
            except OSError:
                verification = {}
        cached[:] = [signature, time.monotonic(), verification]
        out.update(verification)
        return out
    return out


def external(work):
    data = read_json(work / "external.json")
    if data.get("schema") != "chezhi.external.v2" or not fresh(data.get("sampled_at"), 900):
        return {}
    checks = mapping(data, "checks")
    out = {}
    for key in ("license_contract", "admin_access_edge", "admin_backend"):
        entry = mapping(checks, key)
        if entry.get("latest") not in ("up","down","unknown"):
            continue
        counts = {name: integer(entry.get(name), 0, 288) for name in ("up","down","unknown","expected")}
        if None in counts.values() or sum(counts[n] for n in ("up","down","unknown")) > counts["expected"]:
            continue
        out[key] = {**counts, "status": entry["latest"], "sampled_at": data["sampled_at"],
                    "window_start": data.get("window_start") if timestamp(data.get("window_start")) else None}
    return out


def collect(home, work, cache):
    stamp = utc()
    snapshot = read_r2(home)
    backup_mode, paired = paired_backup_info(home, work)
    data = {"schema": "chezhi.ops.v1", "sampled_at": stamp, **hardware(home),
            "local": {}, "processes": {}, "connectors": {}, "external": external(work),
            "backup_mode": backup_mode, "paired_backup": paired,
            "backup": backup_info(home, work, cache["backup"]) if backup_mode == "ordinary" else {}}
    for key in ("source", "license_gateway", "admin_gateway", "database"):
        layer = mapping(mapping(snapshot, "local"), key)
        if layer.get("status") in ("pass","fail"):
            data["local"][key] = {"status": layer["status"], "http": integer(layer.get("http"), 100, 599)}
    data["local"]["watch"] = {"status": "pass" if snapshot else "stale"}
    processes = process_info([
        (str(home / ".chezhi-license-staging/chezhi-server"), "source"),
        (str(home / ".chezhi-license-staging/chezhi-server-android-arm64"), "source"),
        (str(home / ".chezhi-gateway-local-v2/code/chezhi-gateway-android-arm64"), "license_gateway"),
        (str(home / ".chezhi-admin-gateway/admin-gateway"), "admin_gateway"),
        (str(home / ".chezhi-r2/tunnel-watch.py"), "watch"),
    ])
    data["processes"] = {key: val["status"] for key, val in processes.items()}
    if "source" in processes:
        data["serviceUptime"] = processes["source"]["age"]
    tick = cpu_ticks()
    previous = cache.get("cpu")
    if tick and previous:
        elapsed, idle = tick[0]-previous[0], tick[1]-previous[1]
        if elapsed > 0 and 0 <= idle <= elapsed:
            data["cpuPercent"] = round(100 * (elapsed-idle) / elapsed)
    cache["cpu"] = tick
    r1 = home / ".cloudflared/chezhi-m84/managed-v1"
    admin = home / ".chezhi-admin-gateway"
    timeline, history = [], []
    managed = ((r1 / "service", 18446, r1 / "log", "license"),
               (admin / "services/connector", 18448, admin / "connector-logs", "admin"))
    supervisors = 0
    for svc, port, folder, key in managed:
        state = run("sv", "status", str(svc))
        trusted = state is not None and state.returncode == 0
        supervisors += int(trusted)
        if trusted:
            data["processes"][key] = "running" if state.stdout.startswith(b"run:") else "stopped"
        rec = mapping(mapping(snapshot, "connectors"), key)
        changes, earliest = summarize_logs(folder, key)
        timeline.extend(changes)
        if earliest:
            history.append(earliest)
        last = max((event["at"] for event in changes if event["kind"] == "recovered"), default=None)
        data["connectors"][key] = {"state": rec.get("state") if isinstance(rec.get("state"), str) and rec["state"] in R2_STATES else "unknown",
            "ready_http": integer(rec.get("ready_http"), 100, 599), "connections": metric(port),
            "disconnect_events": sum(event["kind"] == "disconnected" for event in changes) if earliest else None,
            **({"last_recovery": last} if last else {})}
    data["local"]["runit"] = {"status": "pass" if supervisors == 2 else "fail"}
    version = bounded(work / "deployment-version", 128, private=True).decode("ascii", "ignore").strip()
    data["version"] = version if re.fullmatch("[0-9a-f]{40}", version) else None
    if data["backup"].get("checksum") == "fail" or data["backup"].get("decode") == "fail":
        timeline.append({"kind": "backup_failed", "service": "backup", "at": data["backup"]["at"]})
    data["events"] = list(itertools.islice(sorted(timeline, key=lambda item: item["at"], reverse=True), 250))
    data["history_since"] = min(history, default=None)
    if time.monotonic() - cache.get("cert_at", -3600) > 300:
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            license_tls = pool.submit(public_cert, "license.082515.online")
            admin_tls = pool.submit(public_cert, "admin.082515.online")
            cache["certs"] = {"source": local_cert(home / ".chezhi-license-staging/tls-cert"),
                "admin_gateway": local_cert(admin / "tls/leaf.pem"), "license": license_tls.result(),
                "admin": admin_tls.result()}
        cache["cert_at"] = time.monotonic()
    data["certificates"] = cache.get("certs", {})
    return data


def publish(work, snapshot):
    temp = tempfile.NamedTemporaryFile(dir=work, prefix=".snapshot-", delete=False)
    with temp:
        temp.write(json.dumps(snapshot, ensure_ascii=True).encode("utf-8"))
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, work / "snapshot.json")


def main():
    os.umask(0o077)
    if sys.argv[1:] not in (["--once"], ["watch"]):
        return 2
    home = Path.home()
    work = home / ".chezhi-m9"
    if work.is_symlink() or not work.is_dir() or work.stat().st_mode & 0o077:
        return 3
    with (work / "collector.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 4
        cache = {"backup": []}
        while True:
            publish(work, collect(home, work, cache))
            if sys.argv[1] == "--once":
                return 0
            time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())