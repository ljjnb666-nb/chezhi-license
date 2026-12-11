import unittest
from private_lifecycle_adapter import Adapter, ROLES, states, expected, effect
from compose_plan import Hold

class PrivateLifecycleTests(unittest.TestCase):
    def test_order_and_reconciliation(self):
        ids={r:str(i+1)*64 for i,r in enumerate(ROLES)}
        images={r:"sha256:"+str(i+5)*64 for i,r in enumerate(ROLES)}
        current=states(ROLES)
        calls=[]
        binding=("a"*32,"b"*32,"c"*64)
        def snapshot():
            return {"states":dict(current),"container_ids":ids,"image_ids":images}
        def action(args):
            calls.append(args)
            role=next(r for r in ids if ids[r]==args[-1])
            current[role]="exited"
        a=Adapter(binding=binding,operation="stop",ids=ids,images=images,identity_digest="d"*64,
                  snapshot=snapshot,action=action,observe_boundary=lambda _:True)
        a.apply("stop_gateways",binding)
        self.assertEqual([x[-1] for x in calls],[ids[r] for r in reversed(ROLES[2:])])
        self.assertEqual(current,expected("stop",3))
        record=dict(transaction_id=binding[0],deployment_id=binding[1],manifest_sha256=binding[2],
                    operation="stop",phase="pending",receipts=[
                        dict(step=s,evidence_sha256=a.receipt(s)) for s in ("verify_identity","quiesce_ingress")])
        a.validate_context(record)
        self.assertEqual(a.observe("stop_gateways",binding),a.receipt("stop_gateways"))
        self.assertEqual(len(calls),3)
        with self.assertRaises(Hold):
            a.apply("stop_gateways",binding)
        current["admin-gateway"]="running"
        with self.assertRaises(Hold):
            a.validate_context(record)
        self.assertIsNone(a.observe("stop_gateways",binding))
        current["admin-gateway"]="exited"
        record["receipts"][0]["evidence_sha256"]="0"*64
        with self.assertRaises(Hold):
            a.validate_context(record)
        with self.assertRaises(Hold):
            effect("rm","private-unix",ids["private-unix"])
