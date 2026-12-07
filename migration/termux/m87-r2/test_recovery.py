import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SPEC = importlib.util.spec_from_file_location("watch", Path(__file__).with_name("tunnel-watch.py"))
watch = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = watch
SPEC.loader.exec_module(watch)


def wait_for(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError("timed out waiting for test service")


def free_ports():
    import socket
    listeners = [socket.socket(), socket.socket()]
    try:
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]
    finally:
        for listener in listeners:
            listener.close()


class Lab(watch.Device):
    def __init__(self, root):
        self.connectors = {}
        for name, port in zip(watch.TUNNELS, free_ports()):
            directory = root / name
            directory.mkdir()
            run = directory / "run"
            run.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).absolute()}" fixture {port} "{directory}"\n')
            run.chmod(0o700)
            self.connectors[name] = watch.Connector(directory, directory / "operation.lock", port, directory / "disabled")
        self.outbound = True
        self.database_ready = True
        self.crash = False

    def wan(self):
        return self.outbound

    def local(self):
        return {name: watch.outcome("pass" if name != "database" or self.database_ready else "fail", "fixture")
                for name in ("database", "source", "license_gateway", "admin_gateway")}

    def restart(self, name):
        result = super().restart(name)
        if self.crash:
            raise RuntimeError("injected interruption after service action")
        return result


def serve(port, directory):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(code if self.path == "/ready" else 404)
            self.end_headers()

        def log_message(self, *_):
            pass

    poison = directory / "503-on-next-start"
    code = 503 if poison.exists() else 200
    if poison.exists():
        poison.unlink()
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


class IncidentJournalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def journal(self, max_bytes=256 * 1024):
        journal = watch.IncidentJournal(self.root, "test-boot", max_bytes=max_bytes)
        self.addCleanup(journal.handler.close)
        return journal

    def test_health_changes_heartbeat_and_probe_detail_exclusion(self):
        journal = self.journal()
        sample = {
            "connectors": {
                name: {"state": "ready", "ready_http": 200, "attempts": 0,
                       "last_attempt_result": "none", "raw_output": "sensitive"}
                for name in watch.TUNNELS
            },
            "local": {name: watch.outcome("pass", "sensitive")
                      for name in ("source", "database", "license_gateway", "admin_gateway")},
            "wan_tcp_7844": None,
            "boottime": 1,
        }
        journal.observe(sample)
        sample["boottime"] = 31
        journal.observe(sample)
        sample["boottime"] = watch.JOURNAL_HEARTBEAT + 1
        journal.observe(sample)
        sample["boottime"] += 30
        sample["local"]["database"]["status"] = "fail"
        sample["connectors"]["admin"].update(state="local_dependency_failed", ready_http=503)
        journal.observe(sample)

        content = (self.root / "incident.jsonl").read_text()
        self.assertNotIn("sensitive", content)
        entries = [json.loads(line) for line in content.splitlines()]
        self.assertEqual([entry["event"] for entry in entries],
                         ["health_changed", "heartbeat", "health_changed"])
        self.assertEqual(entries[0]["boot"], "test-boot")
        self.assertEqual(entries[0]["connectors"]["admin"]["ready_http"], 200)
        self.assertEqual(entries[-1]["connectors"]["admin"]["ready_http"], 503)
        self.assertEqual(entries[-1]["local"]["database"], "fail")

    def test_failed_journal_reports_degraded_and_retries_same_sample(self):
        device = Lab(self.root)
        recovery = watch.Recovery(self.root, device, "test-boot", lambda: 1000)
        recovery.load()
        journal = self.journal()
        path = self.root / "incident.jsonl"
        path.mkdir()  # Open/rotation must fail independent of the test user's mode.
        self.assertEqual(recovery.sample(False, journal)["journal"], "degraded")
        self.assertIsNone(journal.last_written)
        self.assertEqual(recovery.status()["journal"], "degraded")
        path.rmdir()
        self.assertEqual(recovery.sample(False, journal)["journal"], "ok")
        entries = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([entry["event"] for entry in entries], ["health_changed"])

    def test_missing_probe_escalates_without_restart_and_recovers(self):
        device = Lab(self.root)
        recovery = watch.Recovery(self.root, device, "test-boot", lambda: 1000)
        recovery.load()
        current = {name: ("running", (i + 1, 1), 200)
                   for i, name in enumerate(watch.TUNNELS)}
        device.connector = current.__getitem__
        device.restart = lambda _: self.fail("missing probe must never restart connector")
        current["license"] = ("running", (1, 1), None)
        for _ in range(watch.TRIGGER - 1):
            self.assertEqual(recovery.sample(True)["connectors"]["license"]["state"], "probe_unavailable")
        self.assertEqual(recovery.sample(True)["connectors"]["license"]["state"], "probe_unavailable_escalate")
        self.assertEqual(recovery.status()["connectors"]["license"]["state"], "probe_unavailable_escalate")
        current["license"] = ("running", (1, 1), 200)
        self.assertEqual(recovery.sample(True)["connectors"]["license"]["state"], "ready")
        current["license"] = ("running", (1, 1), None)
        self.assertEqual(recovery.sample(True)["connectors"]["license"]["state"], "probe_unavailable")

    def test_rotation_bounds_log_and_retains_latest_events(self):
        journal = self.journal(max_bytes=180)
        for tick in range(12):
            journal.record("monitor_started", tick)
        files = sorted(self.root.glob("incident.jsonl*"))
        self.assertEqual(len(files), 4)
        records = [json.loads(path.read_text()) for path in files]
        self.assertEqual([entry["boottime"] for entry in records], [11, 10, 9, 8])

    def test_sigterm_logs_stop_but_sigkill_leaves_only_last_sample(self):
        for stop_signal, expected_last in ((signal.SIGTERM, "monitor_stopped"),
                                           (signal.SIGKILL, "health_changed")):
            directory = self.root / stop_signal.name
            directory.mkdir()
            path = directory / "incident.jsonl"
            process = subprocess.Popen([sys.executable, __file__, "fixture-monitor", str(directory)],
                                       stdout=subprocess.DEVNULL)
            try:
                wait_for(lambda: path.exists() and "health_changed" in path.read_text())
                process.send_signal(stop_signal)
                self.assertEqual(process.wait(timeout=10),
                                 0 if stop_signal == signal.SIGTERM else -signal.SIGKILL)
                events = [json.loads(line)["event"] for line in path.read_text().splitlines()]
                self.assertEqual(events[0], "monitor_started")
                self.assertEqual(events[-1], expected_last)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.device = Lab(self.root)
        self.processes = {}
        self.counter = 1000
        self.monitor = watch.Recovery(self.root, self.device, "isolated", lambda: self.counter)
        self.monitor.load()
        self.addCleanup(self.stop_all)

    def stop_all(self):
        for name, process in self.processes.items():
            subprocess.run(["sv", "-w", "4", "exit", str(self.device.connectors[name].service)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=6)
            process.wait(timeout=6)

    def start(self, name, unhealthy=False):
        spec = self.device.connectors[name]
        if unhealthy:
            (spec.service / "503-on-next-start").touch()
        self.processes[name] = subprocess.Popen(["runsv", str(spec.service)])
        expected = 503 if unhealthy else 200
        return wait_for(lambda: self.device.connector(name)[1] if watch.readiness(spec.port) == expected else None)

    def ticks(self, times, active=True):
        for _ in range(times):
            self.counter += 30
            data = self.monitor.sample(active)
        return data

    def test_real_503_restarts_only_failed_runit_service(self):
        bad = self.start("license", True)
        good = self.start("admin")
        self.assertEqual(self.ticks(watch.TRIGGER - 1)["connectors"]["license"]["state"], "waiting_for_connector")
        self.assertEqual(self.device.connector("license"), ("running", bad, 503))
        self.assertEqual(self.ticks(1)["connectors"]["license"]["state"], "restart_requested")
        self.assertNotEqual(wait_for(lambda: self.device.connector("license")[1]
                                     if self.device.connector("license")[2] == 200 else None), bad)
        self.assertEqual(self.device.connector("admin"), ("running", good, 200))
        self.assertEqual(self.ticks(3)["connectors"]["license"]["attempts"], 0)

    def test_lock_offline_and_dependency_gate(self):
        self.start("license")
        failed = self.start("admin", True)
        self.device.outbound = False
        self.assertEqual(self.ticks(watch.TRIGGER)["connectors"]["admin"]["state"], "waiting_for_network")
        self.device.outbound = True
        self.device.database_ready = False
        self.assertEqual(self.ticks(watch.TRIGGER)["connectors"]["admin"]["state"], "local_dependency_failed")
        self.device.database_ready = True
        with watch.exclusive(self.device.connectors["admin"].operation_lock) as acquired:
            self.assertTrue(acquired)
            self.assertEqual(self.ticks(watch.TRIGGER)["connectors"]["admin"]["state"], "maintenance_locked")
            self.assertEqual(self.monitor.ledger["admin"]["attempts"], 0)
        self.assertEqual(self.device.connector("admin"), ("running", failed, 503))
        self.assertEqual(self.ticks(1)["connectors"]["admin"]["state"], "restart_requested")

    def test_interruption_retains_restart_reservation(self):
        self.start("license", True)
        self.start("admin")
        self.ticks(watch.TRIGGER - 1)
        self.device.crash = True
        with self.assertRaises(RuntimeError):
            self.ticks(1)
        replacement = watch.Recovery(self.root, self.device, "isolated", lambda: self.counter)
        replacement.load()
        self.assertEqual(replacement.ledger["license"]["attempts"], 1)
        self.assertEqual(replacement.ledger["license"]["result"], "reserved")
        self.assertGreater(replacement.ledger["license"]["retry_at"], self.counter)
        self.assertEqual(replacement.ledger["admin"]["attempts"], 0)

    def test_stale_and_foreign_boot_are_unknown(self):
        self.start("license")
        self.start("admin")
        snapshot = self.ticks(1, False)
        self.assertEqual(snapshot["public"]["admin"]["status"], "unknown")
        self.assertEqual(self.monitor.status()["monitor"], "fresh")
        self.counter += watch.MAX_AGE + 1
        self.assertEqual(self.monitor.status()["monitor"], "unknown_or_stale")
        foreign = watch.Recovery(self.root, self.device, "other-boot", lambda: self.counter)
        self.assertEqual(foreign.status()["monitor"], "unknown_or_stale")

    def test_status_rechecks_database_after_a_healthy_sample(self):
        self.start("license")
        self.start("admin")
        snapshot = self.ticks(1, False)
        self.assertEqual(snapshot["local"]["database"]["status"], "pass")
        self.device.database_ready = False
        status = self.monitor.status()
        self.assertEqual(status["monitor"], "fresh")
        self.assertEqual(status["local"]["database"]["status"], "fail")
        self.assertEqual(status["connectors"]["license"]["state"], "ready")
        self.assertEqual(status["connectors"]["admin"]["state"], "ready")

    def test_corrupt_ledger_and_monitor_lock(self):
        self.monitor.ledger_path.write_text(json.dumps({"boot": "isolated", "connectors": {"license": {}}}))
        with self.assertRaises(ValueError):
            self.monitor.load()
        with watch.exclusive(self.root / "watch.lock") as first, watch.exclusive(self.root / "watch.lock") as second:
            self.assertTrue(first)
            self.assertFalse(second)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "fixture":
        serve(int(sys.argv[2]), Path(sys.argv[3]))
    elif len(sys.argv) > 1 and sys.argv[1] == "fixture-monitor":
        os.umask(0o077)
        root = Path(sys.argv[2])
        recovery = watch.Recovery(root, Lab(root), "fixture")
        recovery.load()
        sys.exit(watch.run_monitor(recovery, "watch"))
    else:
        assert shutil.which("runsv") and shutil.which("sv"), "runit is required"
        unittest.main()
