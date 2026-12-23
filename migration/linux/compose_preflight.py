#!/usr/bin/env python3
"""Read-only Compose host readiness. Never install, pull, start or approve."""
import json
import os
import re
import subprocess
from pathlib import Path

import preflight

HOST = "unix:///var/run/docker.sock"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def command(args):
    try:
        p = subprocess.run(["docker", "--host", HOST, *args], env=ENV,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=10, check=True)
        return p.stdout.decode("utf-8").strip() if len(p.stdout) <= 16384 else None
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def version(raw):
    match = re.fullmatch(r"v?(\d+)\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", raw or "")
    return int(match.group(1)) if match else None


def assess(native, engine, compose, daemon, docker_free):
    blockers = []
    if native.get("architecture") != "amd64" or native.get("cpus", 0) < 2:
        blockers.append("unsupported_host")
    if (native.get("memory_total_bytes") or 0) < 1536 * preflight.MIB:
        blockers.append("host_memory_below_baseline")
    if (native.get("memory_available_bytes") or 0) < 768 * preflight.MIB:
        blockers.append("host_available_memory_below_baseline")
    if (native.get("root_free_bytes") or 0) < 10 * preflight.GIB:
        blockers.append("root_disk_below_baseline")
    if not engine:
        blockers.append("local_docker_unconfirmed")
    if not compose or compose < 2:
        blockers.append("compose_v2_or_later_required")
    if not daemon or daemon.get("os") != "linux" or daemon.get("arch") not in ("amd64", "x86_64"):
        blockers.append("linux_amd64_daemon_unconfirmed")
    if not daemon or daemon.get("memory_limit") is not True:
        blockers.append("daemon_memory_limit_unconfirmed")
    if docker_free is None or docker_free < 10 * preflight.GIB:
        blockers.append("docker_storage_space_unconfirmed_or_low")
    if native.get("occupied_candidate_ports") != []:
        blockers.append("host_listener_inventory_hold")
    return {"schema": "chezhi.compose.preflight.v1",
            "state": "hold" if blockers else "preflight_pass",
            "docker_engine_major": engine, "compose_major": compose,
            "docker_free_bytes": docker_free, "blockers": blockers,
            "deployment_authorized": False, "production_ready": False}


def collect(command=command):
    # Native baseline only; do not require host-native PostgreSQL or systemd.
    try:
        memory = preflight.meminfo(Path("/proc/meminfo").read_text())
        fs = os.statvfs("/")
        native = {"architecture": "amd64" if os.uname().machine == "x86_64" else "other",
                  "cpus": len(os.sched_getaffinity(0)),
                  "memory_total_bytes": memory.get("MemTotal"),
                  "memory_available_bytes": memory.get("MemAvailable"),
                  "root_free_bytes": fs.f_bavail * fs.f_frsize,
                  "occupied_candidate_ports": preflight.listeners(preflight.output(["/usr/bin/ss", "-H", "-ltn"]))}
    except (OSError, AttributeError):
        native = {}
    engine = version(command(["version", "--format", "{{.Server.Version}}"]))
    compose = version(command(["compose", "version", "--short"]))
    raw = command(["info", "--format", '{"os":{{json .OSType}},"arch":{{json .Architecture}},"memory_limit":{{json .MemoryLimit}},"root":{{json .DockerRootDir}}}'])
    daemon = None
    free = None
    try:
        daemon = json.loads(raw or "null")
        if isinstance(daemon, dict) and isinstance(daemon.get("root"), str) and os.path.isabs(daemon["root"]):
            fs = os.statvfs(daemon["root"])
            free = fs.f_bavail * fs.f_frsize
    except (OSError, ValueError):
        pass
    if not isinstance(daemon, dict):
        daemon = None
    return assess(native, engine, compose, daemon, free)


def main():
    report = collect()
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["state"] == "preflight_pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
