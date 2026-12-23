import unittest
import compose_preflight as c
import preflight as p


class ComposePreflightTest(unittest.TestCase):
    def native(self):
        return dict(architecture="amd64", cpus=2, memory_total_bytes=2*p.GIB,
                    memory_available_bytes=p.GIB, root_free_bytes=20*p.GIB,
                    occupied_candidate_ports=[])

    def test_pass_not_approval(self):
        r=c.assess(self.native(), 29, 2, dict(os="linux", arch="x86_64", memory_limit=True), 20*p.GIB)
        self.assertEqual(r["state"], "preflight_pass")
        self.assertFalse(r["deployment_authorized"])
        self.assertFalse(r["production_ready"])

    def test_hold_host(self):
        for change in (dict(architecture="other"), dict(cpus=1),
                       dict(memory_total_bytes=None), dict(memory_available_bytes=1),
                       dict(root_free_bytes=1), dict(occupied_candidate_ports=None),
                       dict(occupied_candidate_ports=[18443])):
            r=c.assess(self.native()|change, 29, 2, dict(os="linux", arch="amd64", memory_limit=True), 20*p.GIB)
            self.assertEqual(r["state"], "hold")

    def test_hold_daemon(self):
        d=dict(os="linux", arch="amd64", memory_limit=True)
        for engine, compose, daemon, disk in ((None,2,d,20*p.GIB), (29,1,d,20*p.GIB),
                (29,2,None,20*p.GIB), (29,2,d|{"memory_limit":False},20*p.GIB),
                (29,2,d|{"arch":"arm64"},20*p.GIB), (29,2,d,None), (29,2,d,p.GIB)):
            self.assertEqual(c.assess(self.native(),engine,compose,daemon,disk)["state"], "hold")

    def test_versions(self):
        self.assertEqual(c.version("v2.40.3"), 2)
        self.assertEqual(c.version("29.4.2"), 29)
        self.assertIsNone(c.version("unknown"))
        self.assertIsNone(c.version(None))


if __name__ == "__main__":
    unittest.main()
