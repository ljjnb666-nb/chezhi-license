import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from compose_plan import Hold
import daily_backup as b
import deployment_txn as t

BIND=("a"*32,"b"*32,"c"*64)
DAY="2026-12-10"
DIGEST="d"*64


class DailyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name

    def start(self,j):
        j.begin(*BIND,"start")
        while j.read()["phase"]!="committed":
            j.advance(*BIND,lambda *_:None,lambda *_:DIGEST)

    def test_daily_repeat_is_observation_only(self):
        with t.locked(self.path) as j:
            self.start(j)
            apply=Mock()
            observe=Mock(return_value=DIGEST)
            b.dispatch(j,BIND,DAY,apply,observe)
            b.dispatch(j,BIND,DAY,apply,observe)
            apply.assert_called_once_with(DAY,BIND)
            self.assertEqual(observe.call_count,2)
            b.dispatch(j,BIND,"2026-12-11",apply,observe)
            self.assertEqual(apply.call_count,2)

    def test_failed_action_blocks_lifecycle_until_observed(self):
        with t.locked(self.path) as j:
            self.start(j)
            with self.assertRaises(RuntimeError):
                b.dispatch(j,BIND,DAY,Mock(side_effect=RuntimeError("fixture")),Mock())
            with self.assertRaisesRegex(Hold,"daily_backup_requires_reconciliation"):
                j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
        self.assertEqual(b.report(self.path,DAY)["state"],"reconciliation_required")
        with t.locked(self.path) as j:
            apply=Mock()
            with self.assertRaises(Hold):
                b.dispatch(j,BIND,DAY,apply,Mock())
            apply.assert_not_called()
            with self.assertRaises(Hold):
                b.reconcile(j,BIND,DAY,lambda *_:None)
            b.reconcile(j,BIND,DAY,lambda *_:DIGEST)
            self.assertEqual(j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")["phase"],"ready")

    def test_requires_active_committed_start(self):
        with t.locked(self.path) as j:
            j.begin(*BIND,"start")
            apply=Mock()
            with self.assertRaises(Hold):
                b.dispatch(j,BIND,DAY,apply,Mock())
            apply.assert_not_called()

    def test_clock_and_changed_same_day_hold(self):
        with t.locked(self.path) as j:
            self.start(j)
            b.dispatch(j,BIND,DAY,lambda *_:None,lambda *_:DIGEST)
            with self.assertRaisesRegex(Hold,"daily_backup_clock_rollback"):
                b.dispatch(j,BIND,"2026-12-09",lambda *_:self.fail("clock"),Mock())
            with self.assertRaisesRegex(Hold,"daily_backup_same_day_changed"):
                b.dispatch(j,BIND,DAY,lambda *_:self.fail("repeat"),lambda *_:"f"*64)
            self.assertEqual(b.read_backup(j.directory)["phase"],"pending")
        with t.locked(self.path) as j:
            with self.assertRaisesRegex(Hold,"daily_backup_same_day_changed"):
                b.reconcile(j,BIND,DAY,lambda *_:"f"*64)
            b.reconcile(j,BIND,DAY,lambda *_:DIGEST)

    def test_missing_controller_with_backup_history_cannot_be_reinitialized(self):
        with t.locked(self.path) as j:
            self.start(j)
            b.dispatch(j,BIND,DAY,lambda *_:None,lambda *_:DIGEST)
        (Path(self.path)/t.STATE).unlink()
        with t.locked(self.path) as j:
            with self.assertRaisesRegex(Hold,"daily_backup_controller_identity_hold"):
                j.begin(*BIND,"start")

    def test_write_failure_before_action(self):
        with t.locked(self.path) as j:
            self.start(j)
            with patch.object(t,"save_private_json",side_effect=OSError("fixture disk full")):
                with self.assertRaises(OSError):
                    b.dispatch(j,BIND,DAY,lambda *_:self.fail("write failure"),Mock())
            with self.assertRaises(Hold):
                j.read()

    def test_corrupt_or_symlink_backup_state_blocks_lifecycle(self):
        with t.locked(self.path) as j:
            self.start(j)
            p=Path(self.path)/b.STATE
            p.write_text("invalid")
            p.chmod(0o600)
            with self.assertRaises(Hold):
                j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")
            p.unlink()
            p.symlink_to(Path(self.path)/t.STATE)
            with self.assertRaises(OSError):
                j.begin_next(BIND[0],"e"*32,*BIND[1:],"stop")

    def test_status_redacted_and_not_live_integrity(self):
        self.assertEqual(b.report(self.path,DAY)["state"],"missing")
        with t.locked(self.path) as j:
            self.start(j)
            b.dispatch(j,BIND,DAY,lambda *_:None,lambda *_:DIGEST)
        report=b.report(self.path,DAY)
        self.assertEqual(report["state"],"recorded_today")
        self.assertFalse(report["live_integrity_verified"])
        self.assertFalse(report["restore_verified"])
        self.assertNotIn(BIND[0],str(report))
        self.assertEqual(b.report(self.path,"2026-12-11")["state"],"daily_due")
        self.assertEqual(b.report(self.path,"2026-12-09")["state"],"clock_hold")


if __name__=="__main__":
    unittest.main()
