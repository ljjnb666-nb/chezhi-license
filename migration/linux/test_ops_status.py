import tempfile
from pathlib import Path
import unittest

import daily_backup as b
import deployment_txn as t
import ops_status as o

BIND=("a"*32,"b"*32,"c"*64)
DAY="2026-12-10"
D="d"*64


class StatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name

    def start(self,j):
        j.begin(*BIND,"start")
        while j.read()["phase"]!="committed":
            j.advance(*BIND,lambda *_:None,lambda *_:D)

    def test_no_write_and_busy(self):
        self.assertEqual(o.report(self.path,DAY)["state"],"uninitialized")
        self.assertEqual(list(Path(self.path).iterdir()),[])
        with t.locked(self.path):
            self.assertEqual(o.report(self.path,DAY)["state"],"busy")

    def test_recorded_and_due_not_live_health(self):
        with t.locked(self.path) as j:
            self.start(j)
            b.dispatch(j,BIND,DAY,lambda *_:None,lambda *_:D)
        result=o.report(self.path,DAY)
        self.assertEqual(result["daily_backup"],"recorded_today")
        self.assertEqual(result["state"],"recorded")
        self.assertFalse(result["live_health_verified"])
        self.assertFalse(result["live_integrity_verified"])
        self.assertFalse(result["restore_verified"])
        self.assertNotIn(BIND[0],str(result))
        self.assertEqual(o.report(self.path,"2026-12-11")["daily_backup"],"daily_due")
        self.assertEqual(o.report(self.path,"2026-12-09")["daily_backup"],"clock_hold")

    def test_maintenance_and_pending(self):
        with t.locked(self.path) as j:
            self.start(j)
            j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
        self.assertEqual(o.report(self.path,DAY)["state"],"maintenance")
        with t.locked(self.path) as j:
            with self.assertRaises(RuntimeError):
                j.advance("e"*32,*BIND[1:],lambda *_:None,lambda *_:(_ for _ in ()).throw(RuntimeError()))
        self.assertEqual(o.report(self.path,DAY)["state"],"hold")

    def test_pending_backup_visible(self):
        with t.locked(self.path) as j:
            self.start(j)
            with self.assertRaises(RuntimeError):
                b.dispatch(j,BIND,DAY,lambda *_:(_ for _ in ()).throw(RuntimeError()),lambda *_:D)
        self.assertEqual(o.report(self.path,DAY)["daily_backup"],"reconciliation_required")

    def test_missing_archive_and_symlink_lock_hold(self):
        with t.locked(self.path) as j:
            self.start(j)
            j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
        (Path(self.path)/t.archive_name(BIND[0])).unlink()
        self.assertEqual(o.report(self.path,DAY)["state"],"hold")
        p=Path(self.path)/t.LOCK
        p.unlink()
        p.symlink_to(Path(self.path)/t.STATE)
        self.assertEqual(o.report(self.path,DAY)["state"],"hold")


    def test_install_recorded_is_not_upgrade_or_live_health(self):
        with t.locked(self.path) as j:
            j.begin(*BIND,"install_preprovisioned")
        self.assertEqual(o.report(self.path,DAY)["state"],"maintenance")
        with t.locked(self.path) as j:
            while j.read()["phase"]!="committed":
                j.advance(*BIND,lambda *_:None,lambda *_:D)
        result=o.report(self.path,DAY)
        self.assertEqual(result["lifecycle"],"install_recorded")
        self.assertEqual(result["state"],"recorded")
        self.assertFalse(result["live_health_verified"])

if __name__=="__main__":
    unittest.main()
