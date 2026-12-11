#!/usr/bin/env python3
"""L4 fresh Ubuntu host inventory. Read-only; no sudo, installs or network probes.

Local facts cannot establish cloud security-group policy, actual public reachability,
release trust or migration custody. Never use this report as deployment approval.
"""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import stat

import compose_preflight as compose
import preflight

PORTS = tuple(sorted(set(preflight.PORTS) | {80, 443, 9090}))
SCHEMA = "chezhi.cloud.l4-host-inventory.v1"


def os_release(raw):
    # No shell evaluation. Only fixed enum values leave this parser.
    fields = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in ("ID", "VERSION_ID"):
            continue
        if key in fields:
            return False
        fields[key] = value.strip('"')
    return fields == {"ID": "ubuntu", "VERSION_ID": "24.04"}


def listener_inventory(raw):
    """Return only fixed candidate port numbers and bind classes, not addresses."""
    if raw is None:
        return None
    found = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            return None
        addr, sep, port = fields[3].rpartition(":")
        if not sep or not port.isascii() or not port.isdigit() or len(port) > 5:
            return None
        number = int(port)
        if not 0 < number <= 65535:
            return None
        if addr == "*":
            kind = "non_loopback"
        else:
            try:
                ip = ipaddress.ip_address(addr.strip("[]").split("%", 1)[0])
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                    ip = ip.ipv4_mapped
                kind = "loopback" if ip.is_loopback else "non_loopback"
            except ValueError:
                return None
        if number in PORTS:
            found.setdefault(number, set()).add(kind)
    return [{"port": number, "bind": sorted(found[number])} for number in sorted(found)]


def assess(*, ubuntu, machine, cpus, memory, disk, systemd, time_sync, listeners, docker_state, docker_report):
    blockers = []
    if not ubuntu or machine != "x86_64":
        blockers.append("ubuntu_24_04_amd64_required")
    if cpus < 2:
        blockers.append("cpu_below_baseline")
    if memory.get("MemTotal", 0) < 1536 * preflight.MIB:
        blockers.append("memory_below_baseline")
    if memory.get("MemAvailable", 0) < 768 * preflight.MIB:
        blockers.append("available_memory_below_baseline")
    if disk is None or disk < 10 * preflight.GIB:
        blockers.append("disk_below_baseline")
    if not systemd:
        blockers.append("systemd_unconfirmed")
    if not time_sync:
        blockers.append("clock_sync_unconfirmed")
    if listeners is None:
        blockers.append("listener_inventory_unconfirmed")
    elif listeners:
        blockers.append("candidate_port_collision")
    if docker_state not in ("absent", "available"):
        blockers.append("docker_partial_or_unavailable")
    if docker_state == "available" and (not isinstance(docker_report, dict) or
                                        docker_report.get("state") != "preflight_pass"):
        blockers.append("compose_preflight_hold")
    state = "hold" if blockers else (
        "host_preparation_candidate" if docker_state == "absent" else "local_docker_candidate")
    return {"schema": SCHEMA, "state": state, "ubuntu_24_04": ubuntu,
            "architecture": "amd64" if machine == "x86_64" else "other",
            "cpus": cpus, "memory_total_bytes": memory.get("MemTotal"),
            "memory_available_bytes": memory.get("MemAvailable"),
            "root_free_bytes": disk, "systemd": systemd, "time_sync": time_sync,
            "candidate_listeners": listeners, "docker_state": docker_state,
            "docker_preflight": docker_report, "blockers": blockers,
            "remaining_gates": ["cloud_security_group_and_firewall_review",
                                "existing_docker_workloads_and_network_review",
                                "trusted_release_and_install_authorization",
                                "private_management_positive_acceptance",
                                "actual_resource_and_restart_acceptance"],
            "public_exposure_verified_absent": False,
            "deployment_authorized": False, "production_ready": False}


def collect():
    def read(path):
        try:
            return Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return ""
    memory = preflight.meminfo(read("/proc/meminfo"))
    try:
        fs = os.statvfs("/")
        disk = fs.f_bavail * fs.f_frsize
    except OSError:
        disk = None
    try:
        cpus = len(os.sched_getaffinity(0))
    except (OSError, AttributeError):
        cpus = 0
    cli = shutil.which("docker", path=compose.ENV["PATH"]) is not None
    try:
        sock = os.lstat("/var/run/docker.sock")
        socket_present = True
        # Symlink or non-socket is an ambiguous local daemon identity.
        socket_valid = stat.S_ISSOCK(sock.st_mode)
    except FileNotFoundError:
        socket_present = socket_valid = False
    except OSError:
        socket_present, socket_valid = True, False
    report = None
    if not cli and not socket_present:
        docker_state = "absent"
    elif cli and socket_valid:
        docker_state = "available"
        report = compose.collect()
    else:
        docker_state = "partial_or_unavailable"
    return assess(ubuntu=os_release(read("/etc/os-release")),
                  machine=os.uname().machine, cpus=cpus, memory=memory, disk=disk,
                  systemd=read("/proc/1/comm").strip() == "systemd",
                  time_sync=(preflight.output(["/usr/bin/timedatectl", "show",
                                               "-p", "NTPSynchronized", "--value"]) or "").strip() == "yes",
                  listeners=listener_inventory(preflight.output(["/usr/bin/ss", "-H", "-ltn"])),
                  docker_state=docker_state, docker_report=report)


def main():
    result = collect()
    print(json.dumps(result, separators=(",", ":")))
    return 1 if result["state"] == "hold" else 0


if __name__ == "__main__":
    raise SystemExit(main())
