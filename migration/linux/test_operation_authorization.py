import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from compose_plan import Hold
import deployment_txn as txn
import operation_authorization as auth
from lifecycle_actions import container_action

NOW=1800000000
BINDING=("a"*32,"b"*32,"c"*64)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.state=self.root/"state"
        self.state.mkdir(mode=0o700)
        self.key=self.root/"key.pem"
        self.pub=self.root/"public.der"
        self.ssl("genpkey","-algorithm","ED25519","-out",str(self.key))
        self.ssl("pkey","-in",str(self.key),"-pubout","-outform","DER","-out",str(self.pub))
        self.public=self.pub.read_bytes()
        self.pin=auth.trust.sha(self.public)
        self.expected=dict(host_sha256="d"*64,release_sha256="e"*64,database_sha256="f"*64,
                           manifest_sha256=BINDING[2],deployment_id=BINDING[1],transaction_id=BINDING[0],
                           previous_transaction_id=None,operation="install_preprovisioned")
        self.context=Mock()
        self.apply=Mock()
        self.observe=Mock(return_value="1"*64)

    def ssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def sign(self,**override):
        data=dict(schema=auth.SCHEMA,**self.expected,issued_at=NOW-1,expires_at=NOW+60)|override
        raw=json.dumps(data).encode()
        src,sig=self.root/"permit",self.root/"signature"
        src.write_bytes(raw)
        self.ssl("pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig))
        return raw,sig.read_bytes()

    def execute(self,permit=None,**override):
        raw,sig=permit or self.sign()
        kwargs=dict(check_context=self.context,apply=self.apply,observe=self.observe,clock=lambda:NOW)|override
        return auth.execute(str(self.state),raw,sig,self.public,self.pin,self.expected,**kwargs)

    def test_real_signature_and_bound_install_then_stop_start(self):
        self.assertEqual(self.execute()["phase"],"committed")
        self.assertEqual([x.args[0] for x in self.apply.call_args_list],list(txn.PLANS["install_preprovisioned"]))
        self.apply.reset_mock()
        self.execute()
        self.apply.assert_not_called()
        self.expected.update(operation="stop",previous_transaction_id=BINDING[0],transaction_id="2"*32)
        self.assertEqual(self.execute()["phase"],"committed")
        self.expected.update(operation="start",previous_transaction_id="2"*32,transaction_id="3"*32)
        self.assertEqual(self.execute()["phase"],"committed")
        with txn.locked(str(self.state)) as journal:
            self.assertEqual(journal.read()["transaction_id"],"3"*32)

    def test_invalid_signature_context_or_window_has_no_effect(self):
        raw,sig=self.sign()
        for permit in ((raw+b" ",sig),self.sign(host_sha256="0"*64),
                       self.sign(database_sha256="0"*64),self.sign(expires_at=NOW),
                       self.sign(expires_at=NOW+901),self.sign(issued_at=NOW+1)):
            with self.subTest(permit=permit[0]),self.assertRaises(Hold):
                self.execute(permit)
            self.assertEqual(list(self.state.iterdir()),[])
        self.apply.assert_not_called()
        self.context.assert_not_called()

    def test_context_failure_prevents_journal_and_effect(self):
        self.context.side_effect=Hold("fixture_host_mismatch")
        with self.assertRaises(Hold):
            self.execute()
        self.assertEqual(txn.status(str(self.state))["state"],"empty")
        self.apply.assert_not_called()

    def test_pending_resume_same_approved_transaction(self):
        self.apply.side_effect=InterruptedError()
        with self.assertRaises(InterruptedError):
            self.execute()
        self.apply.reset_mock(side_effect=True)
        with self.assertRaisesRegex(Hold,"operation_authorization_resume_required"):
            self.execute()
        self.apply.assert_not_called()
        self.execute(resume=True)
        self.assertEqual([x.args[0] for x in self.apply.call_args_list],list(txn.PLANS["install_preprovisioned"][1:]))

    def test_expiry_prevents_remaining_effects(self):
        ticks=[NOW]
        def apply(*_):
            ticks[0]=NOW+61
        self.apply.side_effect=apply
        with self.assertRaisesRegex(Hold,"operation_authorization_expired_or_future"):
            self.execute(clock=lambda:ticks[0])
        self.assertEqual(self.apply.call_count,1)
        self.assertEqual(txn.status(str(self.state))["state"],"pending")

    def test_wrong_predecessor_and_upgrade_denied(self):
        self.expected.update(operation="stop",previous_transaction_id="2"*32)
        with self.assertRaises(Hold):
            self.execute()
        self.expected.update(operation="upgrade")
        with self.assertRaises(Hold):
            self.execute()
        self.apply.assert_not_called()


class ActionTests(unittest.TestCase):
    def test_exact_command_and_refuse_names(self):
        cid="a"*64
        self.assertEqual(container_action("start","origin",cid),["start",cid])
        self.assertEqual(container_action("stop","postgres",cid),["stop","--time","30",cid])
        for args in (("rm","origin",cid),("stop","foreign",cid),("start","origin","origin"),
                     ("stop","origin","--all")):
            with self.assertRaises(Hold):
                container_action(*args)


if __name__=="__main__":
    unittest.main()
