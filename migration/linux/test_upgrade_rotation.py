import tempfile
import unittest
from unittest.mock import patch
import deployment_txn as t
from compose_plan import Hold

DEP="b"*32
MAN="c"*64
PRE="a"*32
NEXT="d"*32
T=dict(old_release_sha256="1"*64,new_release_sha256="2"*64,
       new_manifest_sha256="3"*64,old_sequence=1,new_sequence=2,
       compatibility_sha256="4"*64)


class UpgradeRotationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=self.temp.name
        with t.locked(self.path) as j:
            j.begin(PRE,DEP,MAN,"install_preprovisioned")
            while j.read()["phase"]=="ready":
                j.advance(PRE,DEP,MAN,lambda *_:None,lambda *_:"e"*64)
            self.pre=j.read()

    def test_exact_rotation_and_resume(self):
        with t.locked(self.path) as j:
            a=j.begin_upgrade(PRE,NEXT,DEP,MAN,T)
            self.assertEqual(t.archive_record(j.directory,PRE),self.pre)
            self.assertEqual(a["upgrade_transition"],T)
        with t.locked(self.path) as j:
            self.assertEqual(j.begin_upgrade(PRE,NEXT,DEP,MAN,T),a)
            with self.assertRaises(Hold):
                j.begin_upgrade(PRE,NEXT,DEP,MAN,dict(T,new_sequence=3))
            while j.read()["phase"]=="ready":
                j.advance(NEXT,DEP,MAN,lambda *_:None,lambda *_:"f"*64)
            self.assertEqual(j.read()["phase"],"committed")
            for manifest in (MAN,T["new_manifest_sha256"]):
                with self.assertRaises(Hold):
                    j.begin_next(NEXT,"9"*32,DEP,manifest,"stop")
        self.assertTrue(t.status(self.path)["post_upgrade_rotation_hold"])

    def test_downgrade_and_mismatch_hold(self):
        for changes in (dict(new_sequence=1),dict(old_sequence=3),dict(new_manifest_sha256=MAN),
                        dict(new_release_sha256=T["old_release_sha256"])):
            with t.locked(self.path) as j,self.assertRaises(Hold):
                j.begin_upgrade(PRE,NEXT,DEP,MAN,dict(T,**changes))
        with t.locked(self.path) as j:
            self.assertEqual(j.read(),self.pre)
            self.assertIsNone(t.archive_record(j.directory,PRE))

    def test_archive_before_intent_failure_is_retryable(self):
        with t.locked(self.path) as j:
            with patch.object(j,"write",side_effect=OSError("injected")):
                with self.assertRaises(OSError):
                    j.begin_upgrade(PRE,NEXT,DEP,MAN,T)
        with t.locked(self.path) as j:
            self.assertEqual(j.read(),self.pre)
            self.assertEqual(t.archive_record(j.directory,PRE),self.pre)
            self.assertEqual(j.begin_upgrade(PRE,NEXT,DEP,MAN,T)["phase"],"ready")


if __name__=="__main__":
    unittest.main()
