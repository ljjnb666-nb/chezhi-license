import tempfile
import unittest
from unittest.mock import Mock

from compose_plan import Hold
import daily_backup as b
import deployment_txn as t
import backup_schedule as s

BIND=("a"*32,"b"*32,"c"*64)
DAY="2026-12-10"
NEXT="2026-12-11"
DIGEST="d"*64


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name

    def start(self,j):
        j.begin(*BIND,"start")
        while j.read()["phase"]!="committed":
            j.advance(*BIND,lambda *_:None,lambda *_:DIGEST)

    def test_once_per_day_and_maintenance(self):
        with t.locked(self.path) as j:
            j.begin(*BIND,"start")
            apply=Mock()
            self.assertEqual(s.tick(j,DAY,apply,Mock())["action"],"maintenance_hold")
            apply.assert_not_called()
            self.start(j)
            observe=Mock(return_value=DIGEST)
            self.assertEqual(s.tick(j,DAY,apply,observe)["action"],"dispatched")
            self.assertEqual(s.tick(j,DAY,apply,observe)["action"],"observed")
            apply.assert_called_once_with(DAY,BIND)
            j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
            self.assertEqual(s.tick(j,NEXT,apply,observe)["action"],"maintenance_hold")
            self.assertEqual(apply.call_count,1)

    def test_cross_day_pending_observation_before_new_backup(self):
        with t.locked(self.path) as j:
            self.start(j)
            with self.assertRaises(RuntimeError):
                s.tick(j,DAY,Mock(side_effect=RuntimeError("fixture lost acknowledgement")),Mock())
        with t.locked(self.path) as j:
            apply=Mock()
            observe=Mock(return_value=None)
            with self.assertRaises(Hold):
                s.tick(j,NEXT,apply,observe)
            observe.assert_called_once_with(DAY,BIND)
            apply.assert_not_called()
            observe.return_value=DIGEST
            result=s.tick(j,NEXT,apply,observe)
            self.assertEqual(result["action"],"reconciled")
            self.assertEqual(result["record"]["day_utc"],DAY)
            apply.assert_not_called()
            self.assertEqual(s.tick(j,NEXT,apply,observe)["action"],"dispatched")
            apply.assert_called_once_with(NEXT,BIND)

    def test_future_pending_and_invalid_day_denied(self):
        with t.locked(self.path) as j:
            self.start(j)
            with self.assertRaises(RuntimeError):
                s.tick(j,NEXT,Mock(side_effect=RuntimeError()),Mock())
            apply=Mock()
            observe=Mock()
            for day in (DAY,"20261211","invalid"):
                with self.subTest(day=day), self.assertRaises(Hold):
                    s.tick(j,day,apply,observe)
            apply.assert_not_called()
            observe.assert_not_called()

    def test_missing_controller_denied(self):
        with t.locked(self.path) as j:
            apply=Mock()
            with self.assertRaises(Hold):
                s.tick(j,DAY,apply,Mock())
            apply.assert_not_called()


    def test_committed_install_can_backup_without_redundant_start(self):
        with t.locked(self.path) as j:
            j.begin(*BIND,"install_preprovisioned")
            apply=Mock()
            self.assertEqual(s.tick(j,DAY,apply,Mock())["action"],"maintenance_hold")
            apply.assert_not_called()
            while j.read()["phase"]!="committed":
                j.advance(*BIND,lambda *_:None,lambda *_:DIGEST)
            self.assertEqual(s.tick(j,DAY,apply,Mock(return_value=DIGEST))["action"],"dispatched")
            apply.assert_called_once_with(DAY,BIND)
            self.assertEqual(b.read_backup(j.directory)["transaction_id"],BIND[0])
            j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
            self.assertEqual(s.tick(j,NEXT,apply,Mock())["action"],"maintenance_hold")

if __name__=="__main__":
    unittest.main()
