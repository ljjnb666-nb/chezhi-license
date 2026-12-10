import tempfile
import unittest
from unittest.mock import Mock

from compose_plan import Hold
import deployment_txn as txn
from controller_executor import drive, SUPPORTED

BINDING=("a"*32,"b"*32,"c"*64)
EVIDENCE="d"*64


class ControllerExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=self.temp.name

    def callbacks(self):
        return Mock(),Mock(return_value=EVIDENCE),Mock()

    def test_all_supported_plans_complete_and_committed_does_not_replay(self):
        for operation in SUPPORTED:
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as path:
                apply,observe,validate=self.callbacks()
                with txn.locked(path) as journal:
                    journal.begin(*BINDING,operation)
                    result=drive(journal,BINDING,operation,apply=apply,observe=observe,
                                 validate_context=validate)
                    self.assertEqual(result["phase"],"committed")
                    self.assertEqual([c.args[0] for c in apply.call_args_list],list(txn.PLANS[operation]))
                    self.assertEqual([c.args[0] for c in observe.call_args_list],list(txn.PLANS[operation]))
                    self.assertEqual([c.args[0]["phase"] for c in validate.call_args_list],["ready","committed"])
                    apply.reset_mock()
                    observe.reset_mock()
                    drive(journal,BINDING,operation,apply=apply,observe=observe,validate_context=validate)
                    apply.assert_not_called()
                    observe.assert_not_called()

    def test_pending_requires_explicit_resume_and_never_replays(self):
        apply,observe,validate=self.callbacks()
        with txn.locked(self.path) as journal:
            journal.begin(*BINDING,"start")
            def lost_ack(*_):
                raise InterruptedError()
            with self.assertRaises(InterruptedError):
                drive(journal,BINDING,"start",apply=lost_ack,observe=observe,validate_context=validate)
        with txn.locked(self.path) as journal:
            with self.assertRaisesRegex(Hold,"executor_reconciliation_required"):
                drive(journal,BINDING,"start",apply=apply,observe=observe,validate_context=validate)
            apply.assert_not_called()
            observe.assert_not_called()
            drive(journal,BINDING,"start",apply=apply,observe=observe,validate_context=validate,resume=True)
            self.assertEqual([c.args[0] for c in apply.call_args_list],list(txn.PLANS["start"][1:]))
            self.assertEqual([c.args[0] for c in observe.call_args_list],list(txn.PLANS["start"]))

    def test_validation_or_unconfirmed_observation_blocks_actions(self):
        apply,observe,validate=self.callbacks()
        with txn.locked(self.path) as journal:
            journal.begin(*BINDING,"stop")
            validate.side_effect=Hold("fixture_identity_changed")
            with self.assertRaises(Hold):
                drive(journal,BINDING,"stop",apply=apply,observe=observe,validate_context=validate)
            apply.assert_not_called()
            self.assertEqual(journal.read()["phase"],"ready")
            validate.side_effect=None
            observe.return_value=None
            with self.assertRaises(Hold):
                drive(journal,BINDING,"stop",apply=apply,observe=observe,validate_context=validate)
            self.assertEqual(journal.read()["phase"],"pending")
            apply.reset_mock()
            with self.assertRaises(Hold):
                drive(journal,BINDING,"stop",apply=apply,observe=observe,validate_context=validate,resume=True)
            apply.assert_not_called()

    def test_foreign_operation_or_binding_rejected(self):
        apply,observe,validate=self.callbacks()
        with txn.locked(self.path) as journal:
            journal.begin(*BINDING,"start")
            for binding,operation in ((BINDING,"upgrade"),(BINDING,"stop"),(("e"*32,*BINDING[1:]),"start")):
                with self.assertRaises(Hold):
                    drive(journal,binding,operation,apply=apply,observe=observe,validate_context=validate)
            apply.assert_not_called()
            observe.assert_not_called()
            validate.assert_not_called()


if __name__=="__main__":
    unittest.main()
