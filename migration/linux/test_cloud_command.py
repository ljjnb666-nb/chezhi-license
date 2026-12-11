import tempfile
import unittest
from unittest.mock import Mock,patch
from pathlib import Path
import cloud_command as c
import deployment_entry as entry
import deployment_txn as txn
from compose_plan import Hold

B=("a"*32,"b"*32,"c"*64)
IDS={role:str(i+1)*64 for i,role in enumerate(c.adoption.ROLES)}
DB="d"*64
SYSTEM="1234567890123456789"


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=self.tmp.name

    def seed(self,journal):
        journal.begin(*B,c.install.OP)
        for i,step in enumerate(txn.PLANS[c.install.OP]):
            prefix={role:IDS[role] for role in c.install.boundary(i+1)}
            journal.advance(*B,lambda *_:None,
                            lambda s,ctx:c.install.digest([ctx,s,prefix,DB]))
        stopped=("e"*32,*B[1:])
        journal.begin_next(B[0],*stopped,"stop")
        while journal.read()["phase"]!="committed":
            journal.advance(*stopped,lambda *_:None,
                            lambda s,ctx:c.lifecycle.digest([ctx,s,IDS,DB,SYSTEM]))
        return stopped

    def test_chain_checks_all_install_and_lifecycle_receipts(self):
        with txn.locked(self.path) as journal:
            stopped=self.seed(journal)
            record=journal.read()
            self.assertEqual(c.verify_lineage(journal,record,IDS,DB,SYSTEM,stopped),B[0])
            for ids,db,system in ((dict(IDS,origin="9"*64),DB,SYSTEM),(IDS,"f"*64,SYSTEM),
                                  (IDS,DB,"9876543210987654321")):
                with self.assertRaises(Hold):
                    c.verify_lineage(journal,record,ids,db,system,stopped)
            original=txn.archive_record(journal.directory,B[0])
            original["receipts"][0]["evidence_sha256"]="f"*64
            txn.save_state(journal.directory,original,txn.archive_name(B[0]))
            with self.assertRaisesRegex(Hold,"cloud_command_install_receipt"):
                c.verify_lineage(journal,record,IDS,DB,SYSTEM,stopped)

    def test_only_current_upgrade_predecessor_can_anchor_history(self):
        with txn.locked(self.path) as journal:
            stopped=self.seed(journal)
            running=("8"*32,*B[1:])
            journal.begin_next(stopped[0],*running,"start")
            while journal.read()["phase"]=="ready":
                journal.advance(*running,lambda *_:None,
                                lambda s,ctx:c.lifecycle.digest([ctx,s,IDS,DB,SYSTEM]))
            previous=journal.read()
            transition=dict(old_release_sha256="1"*64,new_release_sha256="2"*64,
                            new_manifest_sha256="3"*64,old_sequence=1,new_sequence=2,
                            compatibility_sha256="4"*64)
            upgrade=("9"*32,*B[1:])
            journal.begin_upgrade(running[0],*upgrade,transition)
            with self.assertRaises(Hold):
                c.verify_lineage(journal,previous,IDS,DB,SYSTEM,running)
            self.assertEqual(c.verify_lineage(journal,previous,IDS,DB,SYSTEM,running,
                             upgrade_predecessor=True),B[0])
            with self.assertRaises(Hold):
                c.verify_lineage(journal,txn.archive_record(journal.directory,stopped[0]),
                                 IDS,DB,SYSTEM,stopped,upgrade_predecessor=True)

    def test_missing_archive_holds(self):
        with txn.locked(self.path) as journal:
            stopped=self.seed(journal)
            record=journal.read()
            (Path(self.path)/txn.archive_name(B[0])).unlink()
            with self.assertRaises(Hold):
                c.verify_lineage(journal,record,IDS,DB,SYSTEM,stopped)

    def test_lock_and_current_record_required(self):
        with txn.locked(self.path) as journal:
            stopped=self.seed(journal)
            record=journal.read()
            with self.assertRaises(Hold):
                c.verify_lineage(journal,dict(record,phase="pending"),IDS,DB,SYSTEM,stopped)
        with self.assertRaises(Hold):
            c.verify_lineage(journal,record,IDS,DB,SYSTEM,stopped)


class PlanTests(unittest.TestCase):
    def test_only_expected_state_can_plan(self):
        for op,mode,state,verified in (("install_preprovisioned","preprovisioned_install_candidate","uninitialized",False),
                       ("start","existing_adoption_candidate","maintenance",False),
                       ("stop","existing_adoption_candidate","recorded",True)):
            report=dict(mode=mode,controller_state=state,database_identity_verified=verified)
            result=entry.operation_plan(report,op)
            self.assertEqual(result["steps"],list(txn.PLANS[op]))
            self.assertFalse(result["deployment_authorized"])
            self.assertFalse(result["production_ready"])
            for other in ("install_preprovisioned","start","stop","upgrade"):
                if other!=op:
                    with self.assertRaises(Hold):
                        entry.operation_plan(report,other)


if __name__=="__main__":
    unittest.main()
