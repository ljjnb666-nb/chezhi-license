import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import cloud_command as c
import deployment_txn as t
import upgrade_lineage as l
from compose_plan import Hold

DEP="b"*32
OLD="c"*64
NEW="d"*64
INSTALL="a"*32
UP="e"*32
ACT="f"*32
DB="9"*64
HOST="8"*64
SYSTEM="1234567890123456789"
IDS={r:str(i+1)*64 for i,r in enumerate(c.adoption.ROLES)}
NEW_IDS=dict(IDS,origin="5"*64)
TRANS=dict(old_release_sha256="1"*64,new_release_sha256="2"*64,new_manifest_sha256=NEW,
           old_sequence=1,new_sequence=2,compatibility_sha256="3"*64)
PIN=(2,"2"*64)


class UpgradeLineageTests(unittest.TestCase):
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
        self.pin=l.trust.sha(self.public)

    def ssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def sign(self,data):
        raw=json.dumps(data,separators=(",",":")).encode()
        src,sig=self.root/"raw",self.root/"sig"
        src.write_bytes(raw)
        self.ssl("pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig))
        return raw,sig.read_bytes()

    def seed(self,j):
        binding=(INSTALL,DEP,OLD)
        j.begin(*binding,c.install.OP)
        for i,step in enumerate(t.PLANS[c.install.OP]):
            prefix={r:IDS[r] for r in c.install.boundary(i+1)}
            j.advance(*binding,lambda *_:None,lambda s,ctx:c.install.digest([ctx,s,prefix,DB]))
        ub=(UP,DEP,OLD)
        j.begin_upgrade(INSTALL,*ub,TRANS)
        def receipt(step,ctx):
            if step=="switch_runtime":
                return t.record_digest([ub,step,NEW,IDS,NEW_IDS,SYSTEM,"7"*64])
            return "7"*64
        while j.read()["phase"]=="ready":
            j.advance(*ub,lambda *_:None,receipt)
        upgrade=j.read()
        data=dict(schema=l.SCHEMA,host_sha256=HOST,deployment_id=DEP,activation_id=ACT,upgrade_id=UP,
                  upgrade_record_sha256=t.record_digest(upgrade),database_sha256=DB,system_identifier=SYSTEM,
                  old_ids=IDS,new_ids=NEW_IDS,transition=TRANS,review_report_sha256="6"*64)
        self.data=data
        self.proof=self.sign(data)
        j.activate_upgrade(UP,ACT,DEP,NEW,verify=lambda _:l.trust.sha(self.proof[0]))

    def verify(self,j,**kwargs):
        args=dict(activation_proofs={ACT:self.proof},review_key=self.public,review_key_pin=self.pin,
                  host_sha256=HOST,release_pin=PIN)
        return c.verify_lineage(j,j.read(),NEW_IDS,DB,SYSTEM,("0"*32,DEP,NEW),**(args|kwargs))

    def test_signed_handoff_reaches_original_install_and_later_stop(self):
        with t.locked(str(self.state)) as j:
            self.seed(j)
            self.assertEqual(self.verify(j),INSTALL)
            binding=("0"*32,DEP,NEW)
            j.begin_next(ACT,*binding,"stop")
            while j.read()["phase"]=="ready":
                j.advance(*binding,lambda *_:None,lambda s,ctx:c.lifecycle.digest([ctx,s,NEW_IDS,DB,SYSTEM]))
            self.assertEqual(self.verify(j),INSTALL)

    def test_missing_signature_wrong_pin_and_old_release_hold(self):
        with t.locked(str(self.state)) as j:
            self.seed(j)
            for args in (dict(activation_proofs={}),dict(review_key_pin="0"*64),dict(host_sha256="0"*64),
                         dict(release_pin=(1,"1"*64)),dict(activation_proofs={ACT:(self.proof[0]+b" ",self.proof[1])})):
                with self.assertRaises(Hold):
                    self.verify(j,**args)
            wrong=self.sign(dict(self.data,new_ids=dict(NEW_IDS,postgres="6"*64)))
            with self.assertRaises(Hold):
                self.verify(j,activation_proofs={ACT:wrong})

    def test_changed_archived_receipt_and_install_receipt_hold(self):
        with t.locked(str(self.state)) as j:
            self.seed(j)
            old=t.archive_record(j.directory,UP)
            changed=json.loads(json.dumps(old))
            changed["receipts"][0]["evidence_sha256"]="6"*64
            t.save_state(j.directory,changed,t.archive_name(UP))
            with self.assertRaises(Hold):
                self.verify(j)
            t.save_state(j.directory,old,t.archive_name(UP))
            initial=t.archive_record(j.directory,INSTALL)
            initial["receipts"][0]["evidence_sha256"]="6"*64
            t.save_state(j.directory,initial,t.archive_name(INSTALL))
            with self.assertRaises(Hold):
                self.verify(j)


if __name__=="__main__":
    unittest.main()
