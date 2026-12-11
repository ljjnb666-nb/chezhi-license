import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

from compose_plan import Hold
import deployment_entry as e

IDS=[str(i)*64 for i in range(1,5)]


class EntryTests(unittest.TestCase):
    def check(self,raw,new=None,existing=None):
        new=new or Mock(return_value={"state":"inventory_pass"})
        existing=existing or Mock(return_value={"state":"structure_verified",
                                               "container_ids":dict(zip(e.adoption.ROLES,IDS))})
        command=Mock(return_value=raw)
        with patch.object(e.trust,"verify_local") as verify:
            result=e.assess({}, {}, command,new_inventory=new,existing_inventory=existing)
            verify.assert_called_once_with({}, {}, command)
        return result,new,existing

    def test_empty_preprovisioned_path(self):
        result,new,existing=self.check("")
        self.assertEqual(result["mode"],"preprovisioned_install_candidate")
        new.assert_called_once()
        existing.assert_not_called()

    def test_existing_stack_path(self):
        result,new,existing=self.check("\n".join(IDS))
        self.assertEqual(result["mode"],"existing_adoption_candidate")
        new.assert_not_called()
        existing.assert_called_once()

    def test_partial_duplicate_and_unavailable_hold(self):
        for raw in (None,IDS[0],"\n".join([IDS[0]]*4),"foreign"):
            with self.subTest(raw=raw),self.assertRaises(Hold):
                self.check(raw)

    def test_failed_inventory_and_changed_container_set(self):
        with self.assertRaises(Hold):
            self.check("",new=Mock(return_value={"state":"hold"}))
        with self.assertRaises(Hold):
            self.check("\n".join(IDS),existing=Mock(return_value={"state":"structure_verified",
                         "container_ids":dict(zip(e.adoption.ROLES,IDS[:3]+["f"*64]))}))

    def test_release_check_precedes_any_inventory(self):
        command=Mock()
        with patch.object(e.trust,"verify_local",side_effect=Hold("fixture")):
            with self.assertRaises(Hold):
                e.assess({}, {},command)
        command.assert_not_called()


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.manifest={"deployment_id":"a"*32}
        self.manifest_sha="b"*64
        self.db={"database":"chezhi","system_identifier":"1234567890123456789",
                 "database_oid":"16384","generation":1,"mode":"server","binding_matches":True,
                 "postgres_major":18,"schema_version":12,"namespace":"1"*64,
                 "signing_scope":"2"*64,"signing_public_key":"3"*64,"signing_history_matches":True}
        self.expected=e.database.digest(self.db)
        self.observed={"state":"structure_verified","lifecycle":"running",
                       "container_ids":dict(zip(e.adoption.ROLES,IDS))}
        self.existing=Mock(return_value=self.observed)
        self.new=Mock(return_value={"state":"inventory_pass"})
        self.host=Mock(return_value={"state":"preflight_pass"})
        self.controller=Mock(return_value={"state":"recorded","lifecycle":"start_recorded"})
        self.command=Mock(side_effect=lambda args: json.dumps(self.db) if args[0]=="exec" else "\n".join(IDS))

    def check(self):
        with patch.object(e.trust,"verify_local"):
            return e.prepare({},self.manifest,self.manifest_sha,self.expected,"/fixture",self.command,
                             host_check=self.host,controller_check=self.controller,
                             new_inventory=self.new,existing_inventory=self.existing)

    def test_existing_running_verified_without_authorizing(self):
        report=self.check()
        self.assertEqual(report["state"],"preflight_verified")
        self.assertTrue(report["database_identity_verified"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["deployment_authorized"])
        self.assertIn("authorized_mutating_executor",report["remaining_gates"])
        self.assertNotIn("host_preflight",report["remaining_gates"])
        self.assertNotIn("trusted_database_identity",report["remaining_gates"])
        self.assertNotIn(self.db["system_identifier"],json.dumps(report))
        self.assertIn(e.database.QUERY,[c.args[0][-1] for c in self.command.call_args_list])

    def test_activated_candidate_can_plan_stop(self):
        self.controller.return_value={"state":"recorded","lifecycle":"activation_recorded"}
        report=self.check()
        self.assertEqual(report["state"],"preflight_verified")
        self.assertEqual(e.operation_plan(report,"stop")["steps"],list(e.txn.PLANS["stop"]))
        self.assertFalse(report["deployment_authorized"])

    def test_preprovisioned_and_stopped_remain_partial(self):
        self.controller.return_value={"state":"uninitialized"}
        self.command.side_effect=None
        self.command.return_value=""
        report=self.check()
        self.assertEqual(report["state"],"preflight_partial")
        self.assertFalse(report["database_identity_verified"])
        self.assertTrue(all(c.args[0][0]!="exec" for c in self.command.call_args_list))
        self.command.return_value="\n".join(IDS)
        self.observed["lifecycle"]="exited"
        self.controller.return_value={"state":"maintenance","lifecycle":"stop_recorded"}
        self.assertEqual(self.check()["state"],"preflight_partial")

    def test_host_pending_mismatch_or_bad_db_hold(self):
        self.host.return_value={"state":"hold"}
        with self.assertRaisesRegex(Hold,"deployment_host_preflight_hold"):
            self.check()
        self.host.return_value={"state":"preflight_pass"}
        self.controller.return_value={"state":"hold"}
        with self.assertRaisesRegex(Hold,"deployment_controller_hold"):
            self.check()
        self.controller.return_value={"state":"maintenance","lifecycle":"stop_recorded"}
        with self.assertRaisesRegex(Hold,"deployment_controller_inventory_mismatch"):
            self.check()
        self.controller.return_value={"state":"recorded","lifecycle":"start_recorded"}
        self.expected="f"*64
        with self.assertRaisesRegex(Hold,"database_identity_changed"):
            self.check()

    def test_inventory_and_controller_change_hold(self):
        self.existing.side_effect=[self.observed,dict(self.observed,lifecycle="exited")]
        with self.assertRaisesRegex(Hold,"deployment_inventory_changed"):
            self.check()
        self.existing.side_effect=None
        self.controller.side_effect=[self.controller.return_value,{"state":"busy"}]
        with self.assertRaisesRegex(Hold,"deployment_controller_changed"):
            self.check()

    def test_actual_controller_binding_and_pending(self):
        import deployment_txn as txn
        with tempfile.TemporaryDirectory() as path:
            self.assertEqual(e.ops_status.report(path,"2026-12-10",expected_binding=
                             ("a"*32,"b"*64))["state"],"uninitialized")
            self.assertEqual(list(Path(path).iterdir()),[])
            binding=("c"*32,"a"*32,"b"*64)
            with txn.locked(path) as journal:
                journal.begin(*binding,"start")
                while journal.read()["phase"]!="committed":
                    journal.advance(*binding,lambda *_:None,lambda *_:"d"*64)
            self.assertEqual(e.ops_status.report(path,"2026-12-10",expected_binding=
                             binding[1:])["state"],"recorded")
            self.assertEqual(e.ops_status.report(path,"2026-12-10",expected_binding=
                             ("f"*32,"b"*64))["state"],"hold")
            with txn.locked(path) as journal:
                journal.begin_next(binding[0],"e"*32,*binding[1:],"stop")
            self.assertEqual(e.ops_status.report(path,"2026-12-10",expected_binding=
                             binding[1:])["state"],"hold")


if __name__=="__main__":
    unittest.main()
