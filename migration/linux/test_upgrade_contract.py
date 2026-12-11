import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

import upgrade_contract as u
import deployment_txn as txn
from compose_plan import Hold,SCHEMA,PROJECT

B=("a"*32,"b"*32,"c"*64)
NOW=1800000000
SYSTEM="1234567890123456789"
IDS={role:str(i+1)*64 for i,role in enumerate(u.adoption.ROLES)}


def release(sequence,commit):
    return {"sequence":sequence,"source_commit":commit*40,
            "images":{role:{"reference":role+"@sha256:"+format(i,"x")*64,
                            "image_id":"sha256:"+format(i+6,"x")*64}
                      for i,role in enumerate(u.trust.ROLES,1)}}


def manifest(rel):
    return {"schema":SCHEMA,"project":PROJECT,"deployment_id":B[1],
            "pg_volume":f"{PROJECT}-{B[1]}-pg18",
            "images":{role:rel["images"][role]["reference"] for role in u.plan.SERVICES},
            "hosts":{"license":"license.example.invalid","admin":"admin.example.invalid"},
            "inputs":{role:"/private/"+role for role in u.plan.INPUTS}}


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.old=release(1,"a")
        self.new=release(2,"b")
        self.new["images"]["origin"]={"reference":"origin@sha256:"+"e"*64,"image_id":"sha256:"+"f"*64}
        self.om=manifest(self.old)
        self.nm=manifest(self.new)

    def test_only_forward_application_change(self):
        self.assertEqual(u.verify_transition(self.om,self.nm,self.old,self.new),["origin"])
        for field,value in (("pg_volume","foreign"),("hosts",dict(self.nm["hosts"],admin="other.invalid")),
                            ("inputs",dict(self.nm["inputs"],origin="/other"))):
            with self.subTest(field=field),self.assertRaises(Hold):
                u.verify_transition(self.om,dict(self.nm,**{field:value}),self.old,self.new)
        for role in ("postgres","paired_backup","paired_rehearsal"):
            bad=copy.deepcopy(self.new)
            bad["images"][role]={"reference":role+"@sha256:"+"e"*64,"image_id":"sha256:"+"f"*64}
            with self.assertRaises(Hold):
                u.verify_transition(self.om,manifest(bad),self.old,bad)
        for bad in (dict(self.new,sequence=1),dict(self.new,source_commit="a"*40),dict(self.old,sequence=2,source_commit="b"*40)):
            with self.assertRaises(Hold):
                u.verify_transition(self.om,manifest(bad),self.old,bad)

    def record(self,count,phase):
        return dict(schema=txn.SCHEMA,transaction_id=B[0],deployment_id=B[1],manifest_sha256=B[2],
                    operation="upgrade",phase=phase,receipts=[{"step":s,"evidence_sha256":"d"*64}
                    for s in u.STEPS[:count]])

    def test_rollback_every_boundary(self):
        for n in range(len(u.STEPS)+1):
            for phase in (("committed",) if n==len(u.STEPS) else ("ready","pending")):
                result=u.rollback_policy(self.record(n,phase))
                self.assertFalse(result["automatic_rollback"])
                self.assertFalse(result["restore_over_live_data"])
                if n+(phase=="pending")>u.STEPS.index("start_database"):
                    self.assertEqual(result["state"],"forward_recovery_only")
                elif phase=="pending":
                    self.assertEqual(result["state"],"reconcile_before_decision")
                elif n>u.STEPS.index("switch_runtime"):
                    self.assertEqual(result["state"],"offline_switchback_review_only")
                else:
                    self.assertEqual(result["state"],"cancel_or_resume_review_only")

    def test_switch_requires_exact_receipt_stopped_inventory_and_fence(self):
        with tempfile.TemporaryDirectory() as path,txn.locked(path) as journal:
            journal.begin(*B,"upgrade")
            # Reach the actual durable pending boundary via the journal.
            for _ in range(u.STEPS.index("switch_runtime")):
                journal.advance(*B,lambda *_:None,lambda *_:"d"*64)
            def interrupt(*_):
                raise InterruptedError()
            with self.assertRaises(InterruptedError):
                journal.advance(*B,interrupt,lambda *_:"d"*64)
            states={role:"exited" for role in IDS}
            images={role:self.old["images"][role.replace("-","_")]["image_id"] for role in IDS}
            found={"container_ids":IDS,"image_ids":images,"states":states}
            args=dict(old_manifest=self.om,old_release=self.old,old_ids=IDS,system_id=SYSTEM,
                      pair_root=path,pair_id="fixture",pair_sha256="e"*64,frozen_at=NOW-1,now=NOW,
                      command=Mock(),fence_check=Mock(return_value=True),
                      restore_check=Mock(return_value=True))
            with patch.object(u.trust,"verify_local"),patch.object(u.adoption,"collect",return_value=found), \
                 patch.object(u,"observe_clean_cluster",side_effect=lambda v,i,inventory,*a,**k:
                              SYSTEM if inventory()==states else None), \
                 patch.object(u.backup,"verify",return_value={"evidence_sha256":"d"*64}) as pair:
                self.assertEqual(u.verify_switch_boundary(journal,B,**args)["state"],"offline_switch_gate_verified")
                pair.return_value={"evidence_sha256":"f"*64}
                with self.assertRaisesRegex(Hold,"upgrade_switch_pair_receipt"):
                    u.verify_switch_boundary(journal,B,**args)
                pair.return_value={"evidence_sha256":"d"*64}
                args["restore_check"].return_value=False
                with self.assertRaises(Hold):
                    u.verify_switch_boundary(journal,B,**args)
                args["restore_check"].return_value=True
                states["origin"]="running"
                with self.assertRaises(Hold):
                    u.verify_switch_boundary(journal,B,**args)
                states["origin"]="exited"
                args["fence_check"].return_value=False
                with self.assertRaises(Hold):
                    u.verify_switch_boundary(journal,B,**args)


class CompatibilityTests(unittest.TestCase):
    def test_real_signed_review_and_mismatch(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path)
            key,pub,raw,sig=(root/n for n in ("key","pub","raw","sig"))
            def ssl(*args):
                subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ssl("genpkey","-algorithm","ED25519","-out",str(key))
            ssl("pkey","-in",str(key),"-pubout","-outform","DER","-out",str(pub))
            expected={k:str(i+1)*64 for i,k in enumerate(u.DIGEST_FIELDS)}
            expected["deployment_id"]=B[1]
            data=dict(schema=u.SCHEMA,**expected,schema_version=12,postgres_major=18,
                      mode="same-schema-app-only",issued_at=NOW-1,expires_at=NOW+60)
            raw.write_bytes(json.dumps(data).encode())
            ssl("pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(raw),"-out",str(sig))
            public=pub.read_bytes()
            args=(raw.read_bytes(),sig.read_bytes(),public,u.trust.sha(public))
            self.assertEqual(u.verify_compatibility(*args,expected,NOW),u.trust.sha(args[0]))
            for altered,now in ((dict(expected,database_sha256="f"*64),NOW),(expected,NOW+60)):
                with self.assertRaises(Hold):
                    u.verify_compatibility(*args,altered,now)


if __name__=="__main__":
    unittest.main()
