import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

import cloud_activation_command as a
import cloud_command as c
import deployment_txn as t
import upgrade_lineage as l
from test_upgrade_lineage import UpgradeLineageTests,DEP,OLD,NEW,INSTALL,UP,ACT,DB,HOST,SYSTEM,IDS,NEW_IDS,TRANS
from compose_plan import Hold


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.signer=UpgradeLineageTests()
        self.signer.setUp()
        self.addCleanup(self.signer.doCleanups)
        self.state=self.signer.state
        self.release=dict(sequence=2,images={r.replace("-","_"):{"image_id":"sha256:"+str(i+1)*64}
                          for i,r in enumerate(a.adoption.ROLES)})
        self.manifest={"deployment_id":DEP}
        self.args=dict(raw=b"new",signature=b"sig",key=b"pub",expected_key="7"*64,
                       expected_commit="1"*40,minimum_sequence=2,root=Path("/new"))
        self.transition=dict(TRANS,new_release_sha256=a.trust.sha(b"new"))
        with t.locked(str(self.state)) as j:
            b=(INSTALL,DEP,OLD)
            j.begin(*b,c.install.OP)
            for i,step in enumerate(t.PLANS[c.install.OP]):
                prefix={r:IDS[r] for r in c.install.boundary(i+1)}
                j.advance(*b,lambda *_:None,lambda s,ctx:c.install.digest([ctx,s,prefix,DB]))
            b=(UP,DEP,OLD)
            j.begin_upgrade(INSTALL,*b,self.transition)
            steps=t.PLANS["upgrade"]
            def receipt(step,ctx):
                if step=="verify_paired_backup":
                    return "7"*64
                if step=="switch_runtime":
                    return t.record_digest([b,step,NEW,IDS,NEW_IDS,SYSTEM,"7"*64])
                return t.record_digest([b,step,IDS if steps.index(step)<steps.index("switch_runtime") else NEW_IDS,
                                        DB,SYSTEM,self.transition])
            while j.read()["phase"]=="ready":
                j.advance(*b,lambda *_:None,receipt)
            self.upgrade=j.read()
        data=dict(schema=l.SCHEMA,host_sha256=HOST,deployment_id=DEP,activation_id=ACT,upgrade_id=UP,
                  upgrade_record_sha256=t.record_digest(self.upgrade),database_sha256=DB,system_identifier=SYSTEM,
                  old_ids=IDS,new_ids=NEW_IDS,transition=self.transition,review_report_sha256="6"*64)
        self.raw,self.sig=self.signer.sign(data)
        self.custody=Mock(return_value=True)
        self.fence=Mock(return_value=True)
        self.gateway=Mock(return_value=True)

    def run_activation(self,**overrides):
        args=dict(state_dir=str(self.state),upgrade_id=UP,activation_id=ACT,manifest_path="/new.json",
                  manifest_sha256=NEW,release_args=self.args,completion_raw=self.raw,
                  completion_signature=self.sig,review_key=self.signer.public,review_key_pin=self.signer.pin,
                  host_sha256=HOST,database_sha256=DB,system_id=SYSTEM,container_ids=NEW_IDS,old_ids=IDS,
                  verify_custody=self.custody,fence_check=self.fence,gateway_check=self.gateway)
        found=dict(container_ids=NEW_IDS,image_ids={r:self.release["images"][r.replace("-","_")]["image_id"]
                    for r in a.adoption.ROLES},states=dict.fromkeys(a.adoption.ROLES,"running"))
        with patch.object(a.custody,"observe_host",return_value=dict(host_sha256=HOST,boot_sha256="5"*64)), \
             patch.object(a.plan,"read_manifest",return_value=self.manifest), \
             patch.object(a.trust,"verify_bundle",return_value=self.release), \
             patch.object(a.trust,"verify_local"),patch.object(a.adoption,"collect",return_value=found), \
             patch.object(a.database,"verify",return_value={"system_identifier":SYSTEM}), \
             patch.object(c,"local_command",return_value="ok") as command:
            try:
                return a.activate(**(args|overrides))
            finally:
                self.assertTrue(all(call.args[0][0]=="exec" for call in command.call_args_list))

    def test_signed_activation_and_exact_replay(self):
        result=self.run_activation()
        self.assertEqual(result["operation"],"activate_upgrade")
        self.assertEqual(result["manifest_sha256"],NEW)
        self.assertEqual(self.run_activation(),result)
        with t.locked(str(self.state)) as j:
            self.assertEqual(t.archive_record(j.directory,UP),self.upgrade)
            self.assertEqual(c.verify_lineage(j,j.read(),NEW_IDS,DB,SYSTEM,(ACT,DEP,NEW),
                  activation_proofs={ACT:(self.raw,self.sig)},review_key=self.signer.public,
                  review_key_pin=self.signer.pin,host_sha256=HOST,
                  release_pin=(2,self.transition["new_release_sha256"])),INSTALL)

    def test_bad_signature_custody_health_and_fence_no_handoff(self):
        for overrides in (dict(completion_raw=self.raw+b" "),dict(old_ids=NEW_IDS),
                          dict(review_key_pin=self.args["expected_key"])):
            with self.assertRaises(Hold):
                self.run_activation(**overrides)
        for check in (self.custody,self.gateway,self.fence):
            check.return_value=False
            with self.assertRaises(Hold):
                self.run_activation()
            check.return_value=True
        with t.locked(str(self.state)) as j:
            self.assertEqual(j.read(),self.upgrade)
            self.assertIsNone(t.archive_record(j.directory,UP))


if __name__=="__main__":
    unittest.main()
