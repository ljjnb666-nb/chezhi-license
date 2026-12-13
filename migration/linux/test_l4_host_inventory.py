import json
import unittest
from unittest.mock import patch

import l4_host_inventory as l4
import preflight


class L4HostInventoryTests(unittest.TestCase):
    def baseline(self):
        return dict(ubuntu=True, machine="x86_64", cpus=2,
                    memory={"MemTotal": 2*preflight.GIB, "MemAvailable": preflight.GIB},
                    disk=20*preflight.GIB, systemd=True, time_sync=True,
                    listeners=[], docker_state="absent", docker_report=None)

    def test_fresh_host_is_not_install_approval(self):
        r = l4.assess(**self.baseline())
        self.assertEqual(r["state"], "host_preparation_candidate")
        for key in ("deployment_authorized", "production_ready", "public_exposure_verified_absent"):
            self.assertIs(r[key], False)
        self.assertIn("cloud_security_group_and_firewall_review", r["remaining_gates"])

    def test_docker_candidate_and_partial_state(self):
        b = self.baseline()
        for state, report, want in (
            ("available", {"state": "preflight_pass"}, "local_docker_candidate"),
            ("available", {"state": "hold"}, "hold"),
            ("available", None, "hold"),
            ("partial_or_unavailable", None, "hold"),
        ):
            with self.subTest(state=state, report=report):
                r = l4.assess(**(b | dict(docker_state=state, docker_report=report)))
                self.assertEqual(r["state"], want)
                self.assertFalse(r["deployment_authorized"])

    def test_platform_capacity_time_and_listener_hold(self):
        for change in (dict(ubuntu=False), dict(machine="aarch64"), dict(cpus=1),
                       dict(memory={"MemTotal": 2*preflight.GIB}), dict(disk=0),
                       dict(systemd=False), dict(time_sync=False), dict(listeners=None),
                       dict(listeners=[{"port": 443, "bind": ["non_loopback"]}])):
            with self.subTest(change=change):
                self.assertEqual(l4.assess(**(self.baseline() | change))["state"], "hold")

    def test_os_release_never_executes_or_accepts_other_release(self):
        self.assertTrue(l4.os_release('ID=ubuntu\nVERSION_ID="24.04"\nNAME="Ubuntu"'))
        for raw in ('ID=ubuntu\nVERSION_ID="22.04"', 'ID=debian\nVERSION_ID=24.04',
                    'ID=ubuntu\nID=debian\nVERSION_ID=24.04', 'ID=$(id)\nVERSION_ID=24.04'):
            self.assertFalse(l4.os_release(raw))

    def test_ipv4_ipv6_wildcards_and_redaction(self):
        raw = "\n".join("LISTEN 0 128 "+addr+" *:*" for addr in (
            "127.0.0.1:18443", "[::1]:18443", "0.0.0.0:443",
            "*:80", "[::]:9090", "[fe80::abcd%eth0]:18447",
            "[::ffff:127.0.0.1]:18445", "192.0.2.6:22", "[::1]:443"))
        self.assertEqual(l4.listener_inventory(raw), [
            {"port": 80, "bind": ["non_loopback"]},
            {"port": 443, "bind": ["loopback", "non_loopback"]},
            {"port": 9090, "bind": ["non_loopback"]},
            {"port": 18443, "bind": ["loopback"]},
            {"port": 18445, "bind": ["loopback"]},
            {"port": 18447, "bind": ["non_loopback"]},
        ])
        data = json.dumps(l4.listener_inventory(raw))
        for secret in ("192.0.2.6", "127.0.0.1", "fe80", "eth0"):
            self.assertNotIn(secret, data)

    def test_listener_unknown_fails_closed(self):
        for raw in (None, "invalid", "LISTEN 0 1 invalid:80 *:*",
                    "LISTEN 0 1 127.0.0.1:abc *:*", "LISTEN 0 1 *:70000 *:*"):
            self.assertIsNone(l4.listener_inventory(raw))
        self.assertEqual(l4.listener_inventory(""), [])

    def test_actual_runner_inventory_is_redacted_not_approval(self):
        # Exercise real read-only collection. CI hardware/systemd/Docker is
        # not the purchased target and can legitimately report HOLD.
        r = l4.collect()
        self.assertEqual(r["schema"], l4.SCHEMA)
        self.assertIn(r["state"], ("hold", "host_preparation_candidate", "local_docker_candidate"))
        self.assertFalse(r["deployment_authorized"])
        self.assertFalse(r["production_ready"])
        self.assertFalse(r["public_exposure_verified_absent"])


if __name__ == "__main__":
    unittest.main()
