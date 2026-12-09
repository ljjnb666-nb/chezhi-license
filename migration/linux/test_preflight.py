import unittest
import preflight as p

class TestPreflight(unittest.TestCase):
    def args(self):
        return dict(machine="x86_64",system="Linux",cpus=2,memory={"MemTotal":2*p.GIB,"MemAvailable":p.GIB},
                    free_disk=30*p.GIB,tools=dict.fromkeys(p.TOOLS,True),pg=dict.fromkeys(p.PG_TOOLS,18),
                    occupied=[],systemd=True)
    def test_baseline(self):
        r=p.assess(**self.args())
        self.assertEqual(r["state"],"preflight_pass")
        self.assertFalse(r["deployment_authorized"])
    def test_hold(self):
        for change in ({"machine":"aarch64"},{"cpus":1},{"memory":{}},{"free_disk":p.GIB},
                       {"tools":{}},{"pg":{"pg_dump":17}},{"occupied":None},{"occupied":[18443]},
                       {"systemd":False}):
            r=p.assess(**(self.args()|change))
            self.assertEqual(r["state"],"hold")
            self.assertFalse(r["deployment_authorized"])
    def test_parse(self):
        self.assertEqual(p.meminfo("MemAvailable: 1024 kB\nMemTotal: 2048 kB\n"),{"MemAvailable":1048576,"MemTotal":2097152})
        self.assertEqual(p.listeners("LISTEN 0 128 127.0.0.1:18443 0.0.0.0:*\nLISTEN 0 128 [::]:55439 [::]:*\n"),[18443,55439])
        self.assertEqual(p.listeners("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"),[])
        self.assertIsNone(p.listeners("invalid"))
        self.assertEqual(p.pg_major("pg_dump (PostgreSQL) 18.7 (Ubuntu)\n"),18)
        self.assertIsNone(p.pg_major("untrusted"))
if __name__=="__main__":
    unittest.main()
