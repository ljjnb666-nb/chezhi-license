import unittest
from unittest.mock import Mock,patch
from pathlib import Path

import cloud_upgrade_command as c
from compose_plan import Hold

HOST="a"*64
DB="b"*64
OLD="c"*64
NEW="d"*64
DEP="1"*32
KEY=b"independent-review-key"
REVIEW=c.trust.sha(KEY)
OP="e"*64
COMPAT="f"*64
PUBLISH="7"*64
ARGS=dict(raw=b"old",signature=b"sig",key=b"key",expected_key=PUBLISH,
          expected_commit="1"*40,minimum_sequence=1,root=Path("/old"))
NEXT=dict(ARGS,raw=b"new",root=Path("/new"),minimum_sequence=2)


class CommandTests(unittest.TestCase):
    def args(self):
        return dict(state_dir="/state",transaction_id="2"*32,previous_transaction_id="3"*32,
                    old_manifest_path="/old.json",new_manifest_path="/new.json",
                    old_manifest_sha256=OLD,new_manifest_sha256=NEW,
                    old_release_args=ARGS,new_release_args=NEXT,compat_raw=b"compat",compat_signature=b"sig",
                    compat_key=b"key",compat_key_pin=COMPAT,compatibility_report_sha256="4"*64,
                    retained_keys_sha256="5"*64,host_sha256=HOST,database_sha256=DB,
                    system_id="1234567890123456789",old_ids={r:str(i+1)*64 for i,r in enumerate(c.driver.ROLES)},
                    operator_raw=b"permit",operator_signature=b"sig",operator_key=b"key",operator_key_pin=OP,
                    review_key=KEY,review_key_pin=REVIEW,verify_custody=Mock(return_value=True),
                    fence_check=Mock(return_value=True),pair_capture=Mock(),pair_context=Mock(),
                    restore_check=Mock(),gateway_check=Mock())

    def test_separate_keys_and_host_checked_before_candidate(self):
        for overrides in (dict(operator_key_pin=PUBLISH),dict(review_key_pin=COMPAT),dict(review_key=b"wrong")):
            with patch.object(c.contract,"prepare") as prepare,self.assertRaises(Hold):
                c.execute_upgrade(**(self.args()|overrides))
            prepare.assert_not_called()
        with patch.object(c.custody,"observe_host",return_value={"host_sha256":"0"*64}), \
             patch.object(c.driver,"execute") as execute,self.assertRaises(Hold):
            c.execute_upgrade(**self.args())
        execute.assert_not_called()

    def test_prepared_candidate_binds_signed_release_and_rechecks(self):
        args=self.args()
        prepared=dict(compatibility_sha256="6"*64)
        old=dict(deployment_id=DEP,images={"origin":"old"})
        new=dict(deployment_id=DEP,images={"origin":"new"})
        with patch.object(c.custody,"observe_host",return_value={"host_sha256":HOST,"boot_sha256":"8"*64}), \
             patch.object(c.contract,"prepare",return_value=prepared) as prepare, \
             patch.object(c.plan,"read_manifest",side_effect=lambda path,digest:old if digest==OLD else new), \
             patch.object(c.trust,"verify_bundle",side_effect=lambda **kw:{"sequence":kw["minimum_sequence"]}), \
             patch.object(c.switch,"check_configs"),patch.object(c.driver,"CloudUpgrade") as adapter, \
             patch.object(c.driver,"execute",return_value={"phase":"committed"}) as execute:
            self.assertEqual(c.execute_upgrade(**args),{"phase":"committed"})
            expected=adapter.call_args.args[0]
            self.assertEqual(expected["transition"]["old_release_sha256"],c.trust.sha(b"old"))
            self.assertEqual(expected["transition"]["new_release_sha256"],c.trust.sha(b"new"))
            self.assertEqual(expected["transition"]["new_manifest_sha256"],NEW)
            self.assertEqual(execute.call_args.args[5],expected)
            check=adapter.call_args.kwargs["candidate_check"]
            self.assertTrue(check(expected))
            args["verify_custody"].return_value=False
            with self.assertRaises(Hold):
                check(expected)
            args["verify_custody"].return_value=True
            prepare.return_value=dict(compatibility_sha256="9"*64)
            with self.assertRaises(Hold):
                check(expected)
        args["pair_capture"].assert_not_called()


if __name__=="__main__":
    unittest.main()
