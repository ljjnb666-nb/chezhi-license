import tempfile
from datetime import datetime,timezone
from pathlib import Path
import unittest

import cloud_controller_publish as c
import deployment_txn as t
import daily_backup as b

class CloudControllerProjectionTests(unittest.TestCase):
    def test_binding_and_busy_and_no_live_claim(self):
        with tempfile.TemporaryDirectory() as root:
            dep,manifest="d"*32,"e"*64
            bind=("a"*32,dep,manifest)
            approved=dict(deployment_id=dep,manifest_sha256=manifest)
            day=datetime.now(timezone.utc).date().isoformat()
            self.assertEqual(c.sample(root,"b"*32,approved)["state"],"uninitialized")
            self.assertEqual(list(Path(root).iterdir()),[])
            with t.locked(root) as j:
                j.begin(*bind,"install_preprovisioned")
                while j.read()["phase"]!="committed":
                    j.advance(*bind,lambda *_:None,lambda *_:"c"*64)
                b.dispatch(j,bind,day,lambda *_:None,lambda *_:"f"*64)
                self.assertEqual(c.sample(root,"b"*32,approved)["state"],"busy")
            v=c.sample(root,"b"*32,approved)
            self.assertEqual(v["lifecycle"],"install_recorded")
            self.assertEqual(v["daily_backup"],"recorded_today")
            self.assertNotIn("a"*32,str(v))
            self.assertEqual(c.sample(root,"b"*32,dict(approved,manifest_sha256="f"*64))["state"],"hold")
            self.assertEqual(set(v),{"schema","node_id","deployment_id","manifest_sha256","sampled_at_unix","state","lifecycle","daily_backup"})
