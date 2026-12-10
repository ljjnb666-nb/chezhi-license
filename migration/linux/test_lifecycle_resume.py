import unittest
from compose_plan import Hold
from deployment_txn import PLANS
from compose_lifecycle_fixture import (SERVICES,digest,expected_recovery_states,
                                      verify_lifecycle_receipts)

BINDING=("a"*32,"b"*32,"c"*64)
IDS={role:str(i+1)*64 for i,role in enumerate(SERVICES)}
SYSTEM="1234567890123456789"


class LifecycleResumeTests(unittest.TestCase):
    def record(self,op,count,phase="pending"):
        return {"operation":op,"phase":phase,"receipts":[
            {"step":step,"evidence_sha256":digest([BINDING,step,IDS,SYSTEM])}
            for step in PLANS[op][:count]]}

    def test_exact_recovery_states(self):
        for op,counts in (("stop",[4,4,2,1,0,0]),("start",[0,1,1,2,2,4,4])):
            for index,count in enumerate(counts):
                with self.subTest(op=op,index=index):
                    record=self.record(op,index)
                    result=expected_recovery_states(record)
                    self.assertEqual(result,{r:"running" if r in SERVICES[:count] else "exited" for r in SERVICES})

    def test_reject_nonpending(self):
        for phase in ("ready","committed"):
            with self.assertRaises(Hold):
                expected_recovery_states(self.record("stop",1,phase))

    def test_receipts_bound_to_container_set_and_system(self):
        for op in ("start","stop"):
            record=self.record(op,3)
            verify_lifecycle_receipts(record,BINDING,IDS,SYSTEM)
            for ids,system in ((dict(IDS,postgres="f"*64),SYSTEM),(IDS,"9"*19)):
                with self.assertRaisesRegex(Hold,"fixture_lifecycle_receipt_changed"):
                    verify_lifecycle_receipts(record,BINDING,ids,system)

    def test_transaction_identity_changes_denied(self):
        record=self.record("start",3)
        with self.assertRaises(Hold):
            verify_lifecycle_receipts(record,("e"*32,*BINDING[1:]),IDS,SYSTEM)


if __name__=="__main__":
    unittest.main()
