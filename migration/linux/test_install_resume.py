import unittest

from compose_plan import Hold
from compose_lifecycle_fixture import digest
from deployment_txn import PLANS
from compose_install_fixture import INSTALL_OP, STEP_ROLES, resume_roles, verify_receipts

BINDING=("a"*32,"b"*32,"c"*64)
DB="d"*64
IDS={role:str(i+1)*64 for i,role in enumerate(STEP_ROLES["verify_gateways"])}


class InstallResumeTests(unittest.TestCase):
    def record(self,count,phase):
        steps=PLANS[INSTALL_OP][:count]
        return dict(zip(("transaction_id","deployment_id","manifest_sha256"),BINDING),
                    operation=INSTALL_OP,phase=phase,
                    receipts=[{"step":step,"evidence_sha256":digest(
                        [BINDING,step,{r:IDS[r] for r in STEP_ROLES[step]},DB])}
                        for step in steps])

    def test_every_resume_boundary(self):
        for count in range(len(PLANS[INSTALL_OP])+1):
            phases=("ready","pending") if count<len(PLANS[INSTALL_OP]) else ("committed",)
            for phase in phases:
                with self.subTest(count=count,phase=phase):
                    record=self.record(count,phase)
                    observed={r:IDS[r] for r in resume_roles(record)}
                    pinned=verify_receipts(record,observed,DB)
                    expected=STEP_ROLES[PLANS[INSTALL_OP][count-1]] if count else ()
                    self.assertEqual(pinned,{r:IDS[r] for r in expected})

    def test_changed_acknowledged_container_denied(self):
        record=self.record(3,"pending")
        observed={r:IDS[r] for r in resume_roles(record)}
        observed["postgres"]="f"*64
        with self.assertRaisesRegex(Hold,"install_resume_receipt_changed"):
            verify_receipts(record,observed,DB)

    def test_changed_origin_after_ack_denied(self):
        record=self.record(5,"pending")
        observed={r:IDS[r] for r in resume_roles(record)}
        observed["origin"]="f"*64
        with self.assertRaisesRegex(Hold,"install_resume_receipt_changed"):
            verify_receipts(record,observed,DB)

    def test_missing_pending_postcondition_and_extra_container_denied(self):
        record=self.record(3,"pending")
        for observed in ({"postgres":IDS["postgres"]},IDS):
            with self.assertRaisesRegex(Hold,"install_resume_inventory"):
                verify_receipts(record,observed,DB)

    def test_changed_database_identity_denied(self):
        record=self.record(3,"ready")
        with self.assertRaisesRegex(Hold,"install_resume_receipt_changed"):
            verify_receipts(record,{"postgres":IDS["postgres"]},"f"*64)


if __name__=="__main__":
    unittest.main()
