import copy
import unittest
from unittest.mock import Mock,patch
import cloud_lifecycle_adapter as c
from compose_plan import Hold, SCHEMA, PROJECT
import deployment_txn as txn

BINDING=("a"*32,"b"*32,"c"*64)
IDS={role:str(i+1)*64 for i,role in enumerate(c.ROLES)}
IMAGES={role:"sha256:"+str(i+5)*64 for i,role in enumerate(c.ROLES)}
MANIFEST={"schema":SCHEMA,"project":PROJECT,"deployment_id":BINDING[1],
          "pg_volume":f"{PROJECT}-{BINDING[1]}-pg18",
          "hosts":{"license":"license.example.invalid","admin":"admin.example.invalid"},
          "images":{role.replace("-","_"):role+"@"+IMAGES[role] for role in c.ROLES},
          "inputs":{role.replace("-","_"):"/private/"+role for role in c.ROLES[1:]}}
RELEASE={"images":{role.replace("-","_"):{"image_id":IMAGES[role]} for role in c.ROLES}}


class LifecycleAdapterTests(unittest.TestCase):
    def build(self,op):
        self.current=c.boundary(op,0)
        self.fence=Mock(return_value=True)
        def command(args):
            if args[0] in ("start","stop"):
                role=next(k for k,v in IDS.items() if v==args[-1])
                self.current[role]="running" if args[0]=="start" else "exited"
            return ""
        self.command=Mock(side_effect=command)
        adapter=c.CloudLifecycle(MANIFEST,RELEASE,BINDING,op,IDS,"d"*64,"1234567890123456789",self.command,
                    fence_check=self.fence,trust_check=Mock(return_value=True),
                    lineage_check=Mock(return_value=True),gateway_check=Mock(return_value=True))
        adapter.db_online=Mock(return_value=True)
        adapter.db_offline=Mock(return_value=True)
        return adapter

    def collect(self,*_,**kwargs):
        self.assertTrue(kwargs["allow_partial"])
        return {"state":"structure_verified","container_ids":IDS,"image_ids":IMAGES,"states":dict(self.current)}

    def test_ordered_start_stop_with_observations(self):
        for op in ("start","stop"):
            adapter=self.build(op)
            with patch.object(c.adoption,"collect",side_effect=self.collect):
                for step in txn.PLANS[op]:
                    adapter.apply(step,BINDING)
                    self.assertEqual(adapter.observe(step,BINDING),adapter.receipt(step))
            roles=list(c.ROLES) if op=="start" else list(reversed(c.ROLES))
            effects=[args.args[0] for args in self.command.call_args_list if args.args[0][0] in ("start","stop")]
            self.assertEqual([args[-1] for args in effects],[IDS[role] for role in roles])
            self.assertEqual(self.current,c.boundary(op,len(txn.PLANS[op])))

    def test_fence_and_changed_inventory_block_effect(self):
        adapter=self.build("stop")
        with patch.object(c.adoption,"collect",side_effect=self.collect):
            self.fence.return_value=False
            with self.assertRaises(Hold):
                adapter.apply("stop_gateways",BINDING)
            self.fence.return_value=True
            self.current["origin"]="exited"
            with self.assertRaises(Hold):
                adapter.apply("stop_gateways",BINDING)
        self.command.assert_not_called()

    def test_replaced_id_refused(self):
        adapter=self.build("start")
        changed=dict(IDS,postgres="f"*64)
        with patch.object(c.adoption,"collect",return_value={"state":"structure_verified",
                          "container_ids":changed,"image_ids":IMAGES,"states":self.current}):
            with self.assertRaises(Hold):
                adapter.apply("start_database",BINDING)
        self.command.assert_not_called()

    def test_context_rejects_changed_receipt(self):
        adapter=self.build("start")
        permit=dict(zip(("transaction_id","deployment_id","manifest_sha256"),BINDING),
                    operation="start",database_sha256="d"*64)
        record={"transaction_id":BINDING[0],"operation":"start","phase":"ready",
                "receipts":[{"step":"verify_identity","evidence_sha256":"f"*64}]}
        with patch.object(c.trust,"verify_local"),patch.object(c.adoption,"collect",side_effect=self.collect):
            with self.assertRaisesRegex(Hold,"cloud_lifecycle_receipt_changed"):
                adapter.check_context(permit,record)
            record["receipts"][0]["evidence_sha256"]=adapter.receipt("verify_identity")
            adapter.check_context(permit,record)
        self.command.assert_not_called()


if __name__=="__main__":
    unittest.main()
