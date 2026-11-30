#!/data/data/com.termux/files/usr/bin/python3
"""Termux connector health and bounded, per-service recovery."""
import fcntl
import http.client
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

HOME = Path.home()
BASE = HOME / ".chezhi-r1"
LICENSE = HOME / ".cloudflared/chezhi-m84/managed-v1"
ADMIN = HOME / ".chezhi-admin-gateway"
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
INTERVAL = 30
FAIL_SAMPLES = 6
BACKOFF = (300, 600, 1200)
SERVICES = {
    "license": (LICENSE / "service", LICENSE / "operation.lock", 18446),
    "admin": (ADMIN / "services/connector", ADMIN / "operation.lock", 18448),
}


def boot_time():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def call(*args, timeout=5):
    try:
        return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def ready(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", "/ready")
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return 0
    finally:
        conn.close()


def reachable():
    # Curl bounds both libc DNS and TCP time. A TCP connect alone grants nothing.
    for region in ("region1", "region2"):
        result = call("curl", "-sS", "--noproxy", "*", "--connect-timeout", "4",
                      "--max-time", "5", "-o", "/dev/null",
                      "telnet://" + region + ".v2.argotunnel.com:7844",
                      "--write-out", "%{time_connect}", timeout=6)
        if result and result.stdout.strip() not in ("", "0.000000"):
            return True
    return False


def local_dependency(name):
    if name == "license":
        result = call(str(LICENSE / "tunnelctl"), "local-ready", timeout=8)
        return bool(result and result.returncode == 0)
    result = call("curl", "-sS", "--noproxy", "*", "--max-time", "4",
                  "--cacert", str(ADMIN / "tls/ca.pem"),
                  "--resolve", "admin.082515.online:18447:127.0.0.1",
                  "-H", "Host: admin.082515.online", "-o", "/dev/null",
                  "-w", "%{http_code}", "https://admin.082515.online:18447/login")
    return bool(result and result.returncode == 0 and result.stdout == "403")


def service_mode(path):
    status = call("sv", "status", str(path))
    if not status or status.returncode:
        return "supervisor_unavailable"
    if not status.stdout.startswith("run:"):
        return "stopped"
    return "running"


def restart(name):
    svc, lock_path, port = SERVICES[name]
    with lock_path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "maintenance_locked"
        if service_mode(svc) != "running" or ready(port) != 503:
            return "state_changed"
        if name == "admin" and (ADMIN / "disabled").exists():
            return "disabled"
        if not local_dependency(name) or not reachable():
            return "prerequisite_changed"
        result = call("sv", "-w", "15", "restart", str(svc), timeout=18)
        return "restart_requested" if result and not result.returncode else "restart_failed"


class State:
    def __init__(self):
        self.failures = 0
        self.good = 0
        self.attempts = 0
        self.retry_at = 0

    def classify(self, mode, http, network, dependency, now):
        if mode != "running":
            self.good = self.failures = 0
            return mode
        if http == 200:
            self.failures = 0
            self.good += 1
            if self.good >= 3:
                self.attempts = self.retry_at = 0
            return "ready"
        self.good = 0
        if not network:
            self.failures = 0
            return "waiting_for_network"
        if not dependency or http != 503:
            self.failures = 0
            return "dependency_or_probe_failed"
        self.failures += 1
        if self.attempts >= len(BACKOFF):
            return "escalate"
        if now < self.retry_at:
            return "backoff"
        return "eligible" if self.failures >= FAIL_SAMPLES else "waiting_for_connector"

    def record(self, outcome, now):
        if outcome.startswith("restart_"):
            self.retry_at = now + BACKOFF[self.attempts]
            self.attempts += 1
            self.failures = 0


def status():
    try:
        data = json.loads((BASE / "health.json").read_text())
        age = boot_time() - data["monotonic"]
        if data["boot"] != BOOT or not 0 <= age <= 100:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        print("monitor=stale_or_missing")
        return 1
    for name, (_, _, port) in SERVICES.items():
        live = ready(port)
        data["connectors"][name]["live_http"] = live
        if live != 200 and data["connectors"][name]["state"] == "ready":
            data["connectors"][name]["state"] = "degraded_since_sample"
    print(json.dumps(data, sort_keys=True))
    return 0 if all(x["state"] == "ready" for x in data["connectors"].values()) else 1


def run(single=False):
    states = {name: State() for name in SERVICES}
    previous = {}
    try:
        saved = json.loads((BASE / "health.json").read_text())
        if saved["boot"] == BOOT:
            for name, state in states.items():
                prior = saved["connectors"][name]
                state.attempts = min(len(BACKOFF), max(0, int(prior["attempts"])))
                state.retry_at = min(boot_time() + max(BACKOFF), max(0, float(prior["retry_at"])))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    with (BASE / "watch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            sample = {}
            network = None
            restarted = False
            for name, (svc, _, port) in SERVICES.items():
                mode = service_mode(svc)
                if name == "admin" and (ADMIN / "disabled").exists():
                    mode = "disabled"
                http = ready(port)
                if mode == "running" and http != 200 and network is None:
                    network = reachable()
                state = states[name]
                dependency = mode == "running" and http == 503 and network and local_dependency(name)
                result = state.classify(mode, http, network, dependency, boot_time())
                if result == "eligible" and not single and not restarted:
                    result = restart(name)
                    state.record(result, boot_time())
                    restarted = True
                sample[name] = {"ready_http": http, "state": result, "attempts": state.attempts, "retry_at": state.retry_at}
                if previous.get(name) != result:
                    print(time.strftime("%FT%TZ", time.gmtime()), name, result, flush=True)
                    previous[name] = result
            stamp = {"boot": BOOT, "monotonic": boot_time(),
                     "sample_utc": time.strftime("%FT%TZ", time.gmtime()), "connectors": sample}
            temporary = BASE / "health.next"
            temporary.write_text(json.dumps(stamp))
            temporary.replace(BASE / "health.json")
            if single:
                return
            time.sleep(INTERVAL)


def self_test():
    a, b = State(), State()
    for i in range(12):
        assert a.classify("running", 503, False, True, i) == "waiting_for_network"
    for i in range(FAIL_SAMPLES - 1):
        assert a.classify("running", 503, True, True, i) == "waiting_for_connector"
    assert a.classify("running", 503, True, True, 10) == "eligible"
    a.record("maintenance_locked", 10)
    assert a.attempts == 0
    a.record("restart_requested", 10)
    assert a.classify("running", 503, True, True, 20) == "backoff"
    assert b.classify("running", 200, False, False, 20) == "ready"
    assert b.classify("disabled", 503, True, True, 21) == "disabled"
    assert b.classify("running", 0, True, False, 22) == "dependency_or_probe_failed"
    for n in range(3):
        a.classify("running", 200, False, False, 30 + n)
    assert a.attempts == 0
    for n in range(len(BACKOFF)):
        a.record("restart_failed", 1000 * n)
    assert a.classify("running", 503, True, True, 9999) == "escalate"
    print("state-machine-tests=PASS")


if __name__ == "__main__":
    variant = sys.argv[1:] or ["watch"]
    if variant == ["--self-test"]:
        self_test()
    elif variant == ["--status"]:
        sys.exit(status())
    elif variant in (["watch"], ["--once"]):
        run(variant == ["--once"])
    else:
        sys.exit(2)