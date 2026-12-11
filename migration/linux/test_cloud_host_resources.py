import json
import os
import unittest
from unittest.mock import patch

import cloud_host_resources as r


def net(*rows):
    return "Inter-| Receive | Transmit\n face | bytes | bytes\n"+"\n".join(
        name+": "+" ".join(map(str,[rx]+[0]*7+[tx]+[0]*7)) for name,rx,tx in rows)


class CloudHostResourcesTests(unittest.TestCase):
    def test_cpu_guest_excluded_and_reset(self):
        a=r.cpu("cpu 100 0 30 500 20 0 0 0 5 0\n")
        b=r.cpu("cpu 120 0 40 560 30 0 0 0 15 0\n")
        self.assertEqual(r.cpu_usage(a,b),3000)
        self.assertIsNone(r.cpu_usage(b,a))
        self.assertIsNone(r.cpu_usage(a,a))
        self.assertIsNone(r.cpu("cpu 1 2 x 4 5 6 7 8"))
        self.assertIsNone(r.cpu("cpu 1 2 3 4 5 6 7 8\ncpu 1 2 3 4 5 6 7 8"))
    def test_capacity_and_uptime(self):
        self.assertEqual(r.memory("MemTotal: 4096 kB\nMemAvailable: 1024 kB\n"),
                         dict(total_bytes=4194304,available_bytes=1048576))
        for raw in ("MemTotal: 1 kB\nMemAvailable: 2 kB","MemTotal: 1 kB",
                    "MemTotal: 1 kB\nMemTotal: 2 kB\nMemAvailable: 1 kB"):
            self.assertIsNone(r.memory(raw))
        self.assertIsNone(r.capacity(10,-1))
        self.assertEqual(r.uptime("123.45 90.23"),123)
        self.assertIsNone(r.uptime("nan 1"))
    def test_network_aggregate_reset_and_privacy(self):
        a=r.network(net(("lo",1,2),("eth0",100,200),("veth0",20,30)))
        b=r.network(net(("lo",1000,2000),("eth0",200,400),("veth0",120,230)))
        self.assertEqual(r.network_rate(a,b,1_000_000_000),
                         dict(receive_bytes_per_second=200,transmit_bytes_per_second=400))
        self.assertIsNone(r.network_rate(a,r.network(net(("eth0",999,999))),1_000_000_000))
        self.assertIsNone(r.network_rate(a,r.network(net(("eth0",999,999),("veth0",1,999))),1_000_000_000))
        self.assertIsNone(r.network_rate(a,b,1))
        self.assertIsNone(r.network(net(("eth0",1,1),("eth0",2,2))))
    def test_unavailable_not_zero(self):
        with patch.object(r,"bounded_read",return_value=""),patch.object(r.time,"sleep"),patch.object(r.os,"statvfs",side_effect=OSError):
            data=r.collect("a"*32)
        self.assertEqual(set(data),{"schema","node_id","sampled_at_unix","cpu_busy_basis_points","memory","root_disk","uptime_seconds","non_loopback_network"})
        self.assertTrue(all(data[k] is None for k in ("cpu_busy_basis_points","memory","root_disk","uptime_seconds","non_loopback_network")))
        with self.assertRaises(ValueError):
            r.collect("0"*32)
    @unittest.skipUnless(os.environ.get("CHEZHI_REQUIRE_REAL_HOST_METRICS")=="1","hosted Linux gate")
    def test_actual_host_observation(self):
        data=r.collect("b"*32)
        self.assertEqual(data["schema"],r.SCHEMA)
        self.assertTrue(0<=data["cpu_busy_basis_points"]<=10000)
        for key in ("memory","root_disk"):
            self.assertTrue(0<=data[key]["available_bytes"]<=data[key]["total_bytes"])
        self.assertGreater(data["uptime_seconds"],0)
        self.assertIsNotNone(data["non_loopback_network"])
        self.assertNotIn("eth0",json.dumps(data))
        print("U2_REAL_UNPRIVILEGED_HOST_RESOURCE_SAMPLE PASS")
