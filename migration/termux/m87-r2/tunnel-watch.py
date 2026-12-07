#!/data/data/com.termux/files/usr/bin/python3
"""Run a local, credential-free health monitor; never exposes a listener."""
import contextlib
import fcntl
import http.client
import json
import logging
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path

TUNNELS = ("license", "admin")
INTERVAL = 30
TRIGGER = 6
BACKOFF = (300, 600, 1200)
MAX_AGE = 100
SCHEMA = "chezhi.health.v1"
JOURNAL_HEARTBEAT = 300


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def run_command(*args, timeout=5):
    try:
        return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


@contextlib.contextmanager
def exclusive(path):
    with path.open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True


def write_json(path, content):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".health-")
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(content, output, allow_nan=False)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
        # This matters for the restart intent as well as atomic reader visibility.
        fd_dir = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd_dir)
        finally:
            os.close(fd_dir)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@dataclass(frozen=True)
class Connector:
    service: Path
    operation_lock: Path
    port: int
    disabled: Path | None = None


def readiness(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/ready")
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def outcome(status, scope, http=None):
    value = {"status": status, "scope": scope}
    if http is not None:
        value["http"] = http
    return value


class Device:
    def __init__(self, home):
        self.home = home
        self.origin_ca = home / ".chezhi-admin-gateway/source-ca.pem"
        license_root = home / ".cloudflared/chezhi-m84/managed-v1"
        admin_root = home / ".chezhi-admin-gateway"
        self.connectors = {
            "license": Connector(license_root / "service", license_root / "operation.lock", 18446),
            "admin": Connector(admin_root / "services/connector", admin_root / "operation.lock", 18448,
                               admin_root / "disabled"),
        }

    def supervise(self, name):
        spec = self.connectors[name]
        if spec.disabled is not None and spec.disabled.exists():
            return "disabled", None
        status = run_command("sv", "status", str(spec.service))
        if not status or status.returncode:
            return "supervisor_unavailable", None
        # Limit the parse to the service field. The following logger has its own PID.
        main = status.stdout.partition(";")[0]
        match = re.match(r"^run: .* \(pid ([0-9]+)\)", main)
        if not match or "want down" in main:
            return "stopped", None
        pid = int(match[1])
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return "running", (pid, int(fields[19]))
        except (OSError, ValueError, IndexError):
            return "process_changed", None

    def connector(self, name):
        mode, identity = self.supervise(name)
        return mode, identity, readiness(self.connectors[name].port) if identity else None

    def tls_probe(self, ca, url, expected, scope, *options):
        result = run_command("curl", "-sS", "--noproxy", "*", "--max-time", "3",
                             "--cacert", str(ca), "-o", "/dev/null", "-w", "%{http_code}",
                             *options, url)
        http = int(result.stdout) if result and result.returncode == 0 and result.stdout.isdigit() else None
        return outcome("pass" if http == expected else "fail", scope, http)

    def local(self):
        v2_host = "license.example.invalid"
        admin_host = "admin.082515.online"
        local = {
            "source": self.tls_probe(self.origin_ca, "https://127.0.0.1:18443/readyz", 200,
                                     "source_readiness"),
            "license_gateway": self.tls_probe(self.home / "chezhi-m84-private-access/gateway-ca.pem",
                f"https://{v2_host}:18445/api/v2/licenses/challenge", 405, "route_and_tls",
                "--resolve", f"{v2_host}:18445:127.0.0.1", "-H", f"Host: {v2_host}"),
            "admin_gateway": self.tls_probe(self.home / ".chezhi-admin-gateway/tls/ca.pem",
                f"https://{admin_host}:18447/login", 403, "unauthenticated_policy_and_tls",
                "--resolve", f"{admin_host}:18447:127.0.0.1", "-H", f"Host: {admin_host}"),
        }
        db = run_command("pg_isready", "-q", "-t", "2", "-h", "127.0.0.1", "-p", "55439",
                         "-d", "chezhi", "-U", "chezhi_runtime")
        local["database"] = outcome("pass" if db and db.returncode == 0 else "fail", "accepts_connections")
        return local

    def wan(self):
        for region in ("region1", "region2"):
            result = run_command("curl", "-sS", "--noproxy", "*", "--connect-timeout", "3",
                "--max-time", "4", "--write-out", "%{time_connect}", "-o", "/dev/null",
                f"telnet://{region}.v2.argotunnel.com:7844")
            try:
                if result and float(result.stdout) > 0:
                    return True
            except ValueError:
                pass
        return False

    def restart(self, name):
        result = run_command("sv", "-w", "15", "restart", str(self.connectors[name].service), timeout=18)
        return "restart_requested" if result and result.returncode == 0 else "restart_failed"


class Recovery:
    def __init__(self, base, device, boot_id, clock=now):
        self.base, self.device, self.boot, self.clock = base, device, boot_id, clock
        self.ledger_path = base / "restart-ledger.json"
        self.ledger = {}
        self.failures = dict.fromkeys(TUNNELS, 0)
        self.good = dict.fromkeys(TUNNELS, 0)
        self.missing_probe = dict.fromkeys(TUNNELS, 0)
        self.identities = dict.fromkeys(TUNNELS)
        self.next_turn = 0

    def load(self):
        defaults = {name: {"attempts": 0, "retry_at": 0, "result": "none"} for name in TUNNELS}
        try:
            raw = json.loads(self.ledger_path.read_text())
        except FileNotFoundError:
            self.ledger = defaults
            return
        if raw["boot"] != self.boot:
            self.ledger = defaults
            return
        self.ledger = raw["connectors"]
        if set(self.ledger) != set(TUNNELS):
            raise ValueError("invalid recovery ledger")
        for record in self.ledger.values():
            if (type(record["attempts"]) is not int or not 0 <= record["attempts"] <= len(BACKOFF) or
                type(record["retry_at"]) not in (int, float) or not math.isfinite(record["retry_at"]) or
                record["retry_at"] < 0 or record["result"] not in
                {"none", "reserved", "restart_requested", "restart_failed"}):
                raise ValueError("invalid recovery ledger")

    def persist(self):
        write_json(self.ledger_path, {"boot": self.boot, "connectors": self.ledger})

    def attempt(self, name, identity):
        with exclusive(self.device.connectors[name].operation_lock) as locked:
            if not locked:
                return "maintenance_locked"
            mode, current, code = self.device.connector(name)
            if mode != "running" or current != identity or code != 503:
                return "state_changed"
            if not self.device.wan():
                return "waiting_for_network"
            if not self.dependencies(name, self.device.local()):
                return "local_dependency_failed"
            if self.device.connector(name) != ("running", identity, 503):
                return "state_changed"
            record = self.ledger[name]
            # Reserve the attempt before changing the process. A crash or ambiguous
            # signal outcome consumes this slot rather than restarting twice.
            record["retry_at"] = self.clock() + BACKOFF[record["attempts"]]
            record["attempts"] += 1
            record["result"] = "reserved"
            self.persist()
            self.failures[name] = 0
            record["result"] = self.device.restart(name)
            self.persist()
            return record["result"]

    @staticmethod
    def dependencies(name, local):
        return all(local[layer]["status"] == "pass" for layer in ("source", "database", name+"_gateway"))

    def sample(self, allow_restart, journal=None):
        local = self.device.local()
        samples = {name: self.device.connector(name) for name in TUNNELS}
        wan = self.device.wan() if any(mode == "running" and code == 503
                                      for mode, _, code in samples.values()) else None
        actions = []
        connectors = {}
        for name, (mode, identity, code) in samples.items():
            record = self.ledger[name]
            if self.identities[name] != identity:
                self.identities[name] = identity
                self.failures[name] = self.good[name] = self.missing_probe[name] = 0
            if mode != "running" or code in (200, 503):
                self.missing_probe[name] = 0
            if mode != "running" or code != 200:
                self.good[name] = 0
            if mode != "running" or code != 503 or not wan or not self.dependencies(name, local):
                self.failures[name] = 0
            if mode != "running":
                state = mode
            elif code == 200:
                state = "ready"
                self.good[name] += 1
                if self.good[name] >= 3 and record["attempts"]:
                    record.update(attempts=0, retry_at=0, result="none")
                    self.persist()
            elif code != 503:
                self.missing_probe[name] = min(self.missing_probe[name] + 1, TRIGGER)
                state = ("probe_unavailable_escalate" if self.missing_probe[name] >= TRIGGER
                         else "probe_unavailable")
            elif not self.dependencies(name, local):
                state = "local_dependency_failed"
            elif not wan:
                state = "waiting_for_network"
            else:
                self.failures[name] += 1
                if self.failures[name] < TRIGGER:
                    state = "waiting_for_connector"
                elif record["attempts"] >= len(BACKOFF):
                    state = "escalate"
                elif self.clock() < record["retry_at"]:
                    state = "backoff"
                else:
                    state = "eligible"
                    actions.append(name)
            connectors[name] = {"state": state, "ready_http": code,
                                "attempts": record["attempts"], "last_attempt_result": record["result"]}
        order = TUNNELS[self.next_turn:] + TUNNELS[:self.next_turn]
        if allow_restart and actions:
            name = next(name for name in order if name in actions)
            state = self.attempt(name, samples[name][1])
            record = self.ledger[name]
            connectors[name].update(state=state, attempts=record["attempts"], last_attempt_result=record["result"])
            self.next_turn = (TUNNELS.index(name) + 1) % len(TUNNELS)
        snapshot = {"schema": SCHEMA, "boot": self.boot, "boottime": self.clock(),
                    "sample_utc": time.strftime("%FT%TZ", time.gmtime()), "monitor": "fresh",
                    "connectors": connectors, "local": local, "wan_tcp_7844": wan,
                    "public": {"license_contract": outcome("unknown", "external_probe_required"),
                               "admin": outcome("unknown", "authenticated_probe_required")}}
        if journal is not None:
            snapshot["journal"] = "ok" if journal.observe(snapshot) else "degraded"
        write_json(self.base / "health.json", snapshot)
        return snapshot

    def status(self):
        try:
            data = json.loads((self.base / "health.json").read_text())
            if data["schema"] != SCHEMA or data["boot"] != self.boot or not 0 <= self.clock()-data["boottime"] <= MAX_AGE:
                raise ValueError("stale snapshot")
            if set(data["connectors"]) != set(TUNNELS) or set(data["local"]) != {
                "source", "database", "license_gateway", "admin_gateway"
            }:
                raise ValueError("incomplete snapshot")
            for layer in data["local"].values():
                if layer["status"] not in {"pass", "fail", "unknown"}:
                    raise ValueError("invalid layer status")
            for name in TUNNELS:
                mode, _, code = self.device.connector(name)
                layer = data["connectors"][name]
                layer["live_http"] = code
                if layer["state"] == "ready" and (mode != "running" or code != 200):
                    layer["state"] = "degraded_since_sample"
            data["local"] = self.device.local()
            if not 0 <= self.clock()-data["boottime"] <= MAX_AGE:
                raise ValueError("snapshot expired during live probes")
        except (OSError, ValueError, KeyError, TypeError):
            return {"schema": SCHEMA, "monitor": "unknown_or_stale"}
        return data


class ObservableRotatingHandler(RotatingFileHandler):
    def handleError(self, record):
        # The stdlib handles write and rollover errors internally. Expose failure
        # to the caller without printing paths, exception data or probe payload.
        self.failed = True

    def write(self, record):
        self.failed = False
        self.emit(record)
        return not self.failed


class IncidentJournal:
    def __init__(self, base, boot, max_bytes=256 * 1024):
        self.handler = ObservableRotatingHandler(base / "incident.jsonl", maxBytes=max_bytes,
                                           backupCount=3, encoding="utf-8", delay=True)
        self.boot = boot
        self.previous = None
        self.last_written = None

    def record(self, event, boottime, **fields):
        entry = {"utc": time.strftime("%FT%TZ", time.gmtime()), "boot": self.boot,
                 "boottime": boottime, "event": event, **fields}
        return self.handler.write(logging.makeLogRecord({"msg": json.dumps(entry, allow_nan=False)}))

    def observe(self, data):
        # Persist only the outcomes produced by probes, never subprocess output,
        # endpoint URLs, headers, or response bodies.
        state = {
            "connectors": {
                name: {field: data["connectors"][name][field]
                       for field in ("state", "ready_http", "attempts", "last_attempt_result")}
                for name in TUNNELS
            },
            "local": {name: data["local"][name]["status"]
                      for name in ("source", "database", "license_gateway", "admin_gateway")},
            "wan_tcp_7844": data["wan_tcp_7844"],
        }
        boottime = data["boottime"]
        if state != self.previous:
            event = "health_changed"
        elif boottime - self.last_written >= JOURNAL_HEARTBEAT:
            event = "heartbeat"
        else:
            return True
        if not self.record(event, boottime, **state):
            return False
        self.previous, self.last_written = state, boottime
        return True


def run_monitor(recovery, command):
    if command == "--once":
        data = recovery.sample(False)
        states = {k: v["state"] for k, v in data["connectors"].items()}
        print(data["sample_utc"], json.dumps(states), flush=True)
        return 0

    journal = IncidentJournal(recovery.base, recovery.boot)
    stopped = threading.Event()
    handlers = {sig: signal.signal(sig, lambda *_: stopped.set())
                for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        journal.record("monitor_started", recovery.clock())
        previous = {}
        while not stopped.is_set():
            data = recovery.sample(True, journal)
            states = {k: v["state"] for k, v in data["connectors"].items()}
            states["journal"] = data["journal"]
            if states != previous:
                print(data["sample_utc"], json.dumps(states), flush=True)
                previous = states
            stopped.wait(INTERVAL)
        journal.record("monitor_stopped", recovery.clock())
    except Exception:
        journal.record("monitor_failed", recovery.clock())
        raise
    finally:
        journal.handler.close()
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0


def main(command):
    os.umask(0o077)
    base = Path.home() / ".chezhi-r2"
    device = Device(Path.home())
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    recovery = Recovery(base, device, boot)
    if command == "--status":
        data = recovery.status()
        print(json.dumps(data))
        return 0 if (data["monitor"] == "fresh" and data.get("journal") != "degraded" and all(x["state"] == "ready" for x in data["connectors"].values())
                     and all(x["status"] == "pass" for x in data["local"].values())) else 1
    if command not in ("watch", "--once"):
        return 2
    with exclusive(base / "watch.lock") as locked:
        if not locked:
            return 3
        try:
            recovery.load()
        except (ValueError, TypeError, KeyError):
            print("invalid recovery ledger; operator review required", file=sys.stderr)
            return 4
        return run_monitor(recovery, command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) == 2 else ("watch" if len(sys.argv) == 1 else "")))
