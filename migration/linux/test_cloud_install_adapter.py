import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import cloud_install_adapter as a
from compose_plan import Hold, SCHEMA, PROJECT
import deployment_txn as txn

BINDING=("a"*32,"b"*32,"c"*64)
IDS={role:str(i+1)*64 for i,role in enumerate(a.ROLES)}
MANIFEST={"schema":SCHEMA,"project":PROJECT,"deployment_id":BINDING[1],
          "pg_volume":f"{PROJECT}-{BINDING[1]}-pg18",
          "hosts":{"license":"license.example.invalid","admin":"admin.example.invalid"},
          "images":{role.replace("-","_"):role+"@sha256:"+str(i+5)*64 for i,role in enumerate(a.ROLES)},
          "inputs":{role.replace("-","_"):"/private/"+role for role in a.ROLES[1:]}}


class InstallAdapterTests(unittest.TestCase):
    def setUp(self):
        self.check=Mock(return_value=True)
        self.fence=Mock(return_value=True)
        self.adapter=a.CloudInstall(MANIFEST,{},BINDING,"d"*64,"/tmp",Mock(),
                trust_check=Mock(return_value=True),fence_check=self.fence,
                preprovisioned_check=self.check,gateway_check=Mock(return_value=True))
        self.current={}
        self.adapter.stage=Mock(side_effect=self.stage)
        self.adapter.verify_health=Mock()

    def stage(self,roles):
        if set(roles)!=set(self.current):
            raise Hold("test_stage")
        return self.current.copy()

    def test_fixed_create_command_and_environment(self):
        for step,roles in a.CREATE.items():
            cmd=a.create_command(Path("/tmp"),step)
            self.assertEqual(cmd[-len(roles):],list(roles))
            self.assertIn("--no-recreate",cmd)
            self.assertIn("--no-build",cmd)
            self.assertIn("--no-deps",cmd)
            self.assertEqual(cmd[cmd.index("--pull")+1],"never")
        for step in ("down","rm","upgrade","start"):
            with self.assertRaises(Hold):
                a.create_command(Path("/tmp"),step)
        self.assertNotIn("DOCKER_HOST",a.compose_environment(MANIFEST))

    def test_ordered_install_and_receipt_reopen(self):
        def create(root,step,manifest,release):
            self.current.update({role:IDS[role] for role in a.CREATE[step]})
            return True
        with patch.object(a.trust,"verify_local"),patch.object(a,"run_create",side_effect=create) as run:
            receipts=[]
            for step in txn.PLANS[a.OP]:
                self.adapter.apply(step,BINDING)
                receipts.append({"step":step,"evidence_sha256":self.adapter.observe(step,BINDING)})
            self.assertEqual([call.args[1] for call in run.call_args_list],list(a.CREATE))
            permit=dict(zip(("transaction_id","deployment_id","manifest_sha256"),BINDING),
                        operation=a.OP,database_sha256="d"*64)
            record=dict(permit,phase="committed",receipts=receipts)
            self.adapter.check_context(permit,record)
            record["receipts"][1]["evidence_sha256"]="f"*64
            with self.assertRaisesRegex(Hold,"cloud_install_receipt_changed"):
                self.adapter.check_context(permit,record)

    def test_offline_baseline_and_fence_required(self):
        with patch.object(a.trust,"verify_local"),patch.object(a,"run_create") as run:
            self.check.return_value=False
            with self.assertRaises(Hold):
                self.adapter.apply("create_database",BINDING)
            self.check.return_value=True
            self.fence.return_value=False
            with self.assertRaises(Hold):
                self.adapter.apply("create_database",BINDING)
            run.assert_not_called()

    def test_existing_partial_or_uncertain_install_not_recreated(self):
        self.current={"postgres":IDS["postgres"]}
        with patch.object(a.trust,"verify_local"),patch.object(a,"run_create") as run:
            with self.assertRaises(Hold):
                self.adapter.apply("create_database",BINDING)
            self.assertEqual(self.adapter.observe("create_database",BINDING),
                             self.adapter.receipt("create_database",self.current))
            run.assert_not_called()


if __name__=="__main__":
    unittest.main()
