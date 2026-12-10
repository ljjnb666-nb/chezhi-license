import tempfile
import unittest
from unittest.mock import Mock,patch
from pathlib import Path

import deployment_txn as t
import daily_backup as b
import backup_schedule as schedule
import ops_status
from compose_plan import Hold

PRE="a"*32
DEP="b"*32
OLD="c"*64
UP="d"*32
ACT="e"*32
NEW="3"*64
DAY="2026-12-10"
EVIDENCE="9"*64
T=dict(old_release_sha256="1"*64,new_release_sha256="2"*64",new_manifest_sha256=NEW,
       old_sequence=1,new_sequence=2,compatibility_sha256="4"*64)


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name
        with t.locked(self.path) as j:
            j.begin(PRE,DEP,OLD,"install_preprovisioned")
            self.complete(j,(PRE,DEP,OLD))
            self.old_backup=b.dispatch(j,(PRE,DEP,OLD),DAY,lambda *_:None,lambda *_:"8"*64)
            j.begin_upgrade(PRE,UP,DEP,OLD,T)
            self.complete(j,(UP,DEP,OLD))
            self.upgrade=j.read()

    def complete(self,j,binding):
        while j.read()["phase"]=="ready":
            j.advance(*binding,lambda *_:None,lambda *_:"7"*64)

    def activate(self,j,**kw):
        return j.activate_upgrade(UP,ACT,DEP,NEW,**(dict(verify=lambda _:EVIDENCE)|kw))

    def test_handoff_preserves_history_and_backup_same_day(self):
        with t.locked(self.path) as j:
            activation=self.activate(j)
            self.assertEqual(activation["manifest_sha256"],NEW)
            self.assertEqual(t.archive_record(j.directory,UP),self.upgrade)
            self.assertEqual(b.read_backup(j.directory,t.backup_archive_name(UP)),self.old_backup)
            self.assertEqual(b.read_backup(j.directory),self.old_backup)
            self.assertEqual(t.release_floor(j.directory,j.read()),(2,"2"*64))
            self.assertEqual(self.activate(j),activation)
            with self.assertRaises(Hold):
                self.activate(j,verify=lambda _:"5"*64)
            apply=Mock()
            result=schedule.tick(j,DAY,apply,lambda *_:"8"*64)
            self.assertEqual(result["action"],"observed")
            apply.assert_not_called()
            self.assertEqual(result["record"]["manifest_sha256"],NEW)
            self.assertEqual(result["record"]["evidence_sha256"],"8"*64)
            j.begin_next(ACT,"5"*32,DEP,NEW,"stop")
            self.complete(j,("5"*32,DEP,NEW))
            j.begin_next("5"*32,"6"*32,DEP,NEW,"start")
            self.complete(j,("6"*32,DEP,NEW))
            self.assertEqual(t.release_floor(j.directory,j.read()),(2,"2"*64))
            with self.assertRaises(Hold):
                j.begin_upgrade("6"*32,"7"*32,DEP,NEW,dict(T,new_manifest_sha256="6"*64))
            result=schedule.tick(j,"2026-12-11",apply,lambda *_:"6"*64)
            self.assertEqual(result["action"],"dispatched")
            apply.assert_called_once()
        self.assertEqual(ops_status.report(self.path,"2026-12-11")["state"],"recorded")

    def test_wrong_candidate_or_missing_verifier_no_write(self):
        with t.locked(self.path) as j:
            for evidence in (None,False,"0"*64):
                with self.assertRaises(Hold):
                    self.activate(j,verify=lambda _:evidence)
            with self.assertRaises(Hold):
                j.activate_upgrade(UP,ACT,DEP,OLD,verify=lambda _:EVIDENCE)
            self.assertEqual(j.read(),self.upgrade)
            self.assertIsNone(t.archive_record(j.directory,UP))

    def test_interruption_after_archive_is_retryable(self):
        with t.locked(self.path) as j,patch.object(j,"write",side_effect=OSError("fault")):
            with self.assertRaises(OSError):
                self.activate(j)
        with t.locked(self.path) as j:
            self.assertEqual(j.read(),self.upgrade)
            self.assertEqual(self.activate(j)["phase"],"committed")

    def test_missing_backup_archive_blocks_cross_manifest_operations(self):
        with t.locked(self.path) as j:
            self.activate(j)
            (Path(self.path)/t.backup_archive_name(UP)).unlink()
            apply=Mock()
            with self.assertRaises(Hold):
                schedule.tick(j,DAY,apply,lambda *_:"8"*64)
            with self.assertRaises(Hold):
                j.begin_next(ACT,"5"*32,DEP,NEW,"stop")
            apply.assert_not_called()
        self.assertEqual(ops_status.report(self.path,DAY)["state"],"hold")


if __name__=="__main__":
    unittest.main()
