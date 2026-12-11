import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
import cloud_upgrade_adapter as u
import deployment_txn as t
from compose_plan import Hold

B=("a"*32,"b"*32,"c"*64)
PRE="d"*32
NOW=1800000000
EXPECTED=dict(host_sha256="1"*64,database_sha256="2"*64,system_identifier="1234567890123456789",
              deployment_id=B[1],transaction_id=B[0],previous_transaction_id=PRE,old_manifest_sha256=B[2],
              old_ids={r:str(i+1)*64 for i,r in enumerate(u.ROLES)},
              transition=dict(old_release_sha256="3"*64,new_release_sha256="4"*64,
                              new_manifest_sha256="5"*64,old_sequence=1,new_sequence=2,
                              compatibility_sha256="6"*64))


class DriverTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.state=self.root/"state"
        self.state.mkdir(mode=0o700)
        self.key=self.root/"key"
        self.pub=self.root/"pub"
        self.ssl("genpkey","-algorithm","ED25519","-out",str(self.key))
        self.ssl("pkey","-in",str(self.key),"-pubout","-outform","DER","-out",str(self.pub))
        self.public=self.pub.read_bytes()
        self.pin=u.trust.sha(self.public)
        self.raw,self.sig=self.sign(EXPECTED)
        with t.locked(str(self.state)) as j:
            old=(PRE,*B[1:])
            j.begin(*old,"install_preprovisioned")
            while j.read()["phase"]=="ready":
                j.advance(*old,lambda *_:None,lambda *_:"7"*64)

    def ssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def sign(self,context):
        raw=json.dumps(dict(schema=u.SCHEMA,**context,issued_at=NOW-1,expires_at=NOW+60)).encode()
        src,sig=self.root/"raw",self.root/"sig"
        src.write_bytes(raw)
        self.ssl("pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig))
        return raw,sig.read_bytes()

    def adapter(self):
        a=Mock()
        a.expected=EXPECTED
        a.binding=B
        a.prior_check.return_value=True
        a.observe.return_value="8"*64
        return a

    def run_driver(self,a,resume=False,raw=None,sig=None,now=NOW):
        return u.execute(str(self.state),self.raw if raw is None else raw,self.sig if sig is None else sig,
                         self.public,self.pin,EXPECTED,a,resume=resume,clock=lambda:now)

    def test_signature_precedes_effect_and_rotation(self):
        a=self.adapter()
        for raw,sig,now in ((self.raw+b" ",self.sig,NOW),(self.raw,self.sig,NOW+60),
                            (*self.sign(dict(EXPECTED,transaction_id="e"*32)),NOW)):
            with self.assertRaises(Hold):
                self.run_driver(a,raw=raw,sig=sig,now=now)
        a.apply.assert_not_called()
        with t.locked(str(self.state)) as j:
            self.assertEqual(j.read()["transaction_id"],PRE)

    def test_lost_switch_ack_reconcile_without_apply(self):
        a=self.adapter()
        def effect(j,step,binding,authorized):
            if step=="switch_runtime":
                raise InterruptedError("lost acknowledgement")
        a.apply.side_effect=effect
        with self.assertRaises(InterruptedError):
            self.run_driver(a)
        with t.locked(str(self.state)) as j:
            self.assertEqual(j.read()["phase"],"pending")
            self.assertEqual(len(j.read()["receipts"]),u.SWITCH)
        later=self.adapter()
        with self.assertRaises(Hold):
            self.run_driver(later)
        later.apply.assert_not_called()
        result=self.run_driver(later,resume=True)
        self.assertEqual(result["phase"],"committed")
        self.assertEqual([call.args[1] for call in later.apply.call_args_list],list(u.STEPS[u.SWITCH+1:]))
        self.assertEqual(later.observe.call_args_list[0].args[1],"switch_runtime")

    def test_all_boundaries_and_pg_never_recreated(self):
        changed=("origin","admin-gateway")
        for n in range(len(u.STEPS)+1):
            states=u.states_at(n,changed)
            self.assertNotEqual(states["postgres"],"created")
            if u.SWITCH<n<=u.STEPS.index("start_database"):
                self.assertEqual(states["postgres"],"exited")
                self.assertEqual(states["origin"],"created")
        self.assertEqual(u.states_at(len(u.STEPS),changed),dict.fromkeys(u.ROLES,"running"))


if __name__=="__main__":
    unittest.main()
