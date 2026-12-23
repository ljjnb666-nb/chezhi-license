import json
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import host_custody as h
import offline_pg_identity as offline
from compose_plan import Hold,PROJECT

MACHINE="a"*32
BOOT="12345678-1234-1234-1234-123456789012"
DAEMON="12345678-aaaa-bbbb-cccc-123456789012"
SYSTEM="1234567890123456789"
NOW=1800000000


class HostTests(unittest.TestCase):
    def test_stable_identity_and_boot_separation(self):
        first=h.identity(MACHINE,DAEMON,BOOT)
        new=h.identity(MACHINE,DAEMON,BOOT.replace("9012","9013"))
        self.assertEqual(first["host_sha256"],new["host_sha256"])
        self.assertNotEqual(first["boot_sha256"],new["boot_sha256"])
        self.assertNotEqual(first["host_sha256"],h.identity("b"*32,DAEMON,BOOT)["host_sha256"])
        self.assertNotIn(MACHINE,json.dumps(first))
        for args in (("0"*32,DAEMON,BOOT),(MACHINE,None,BOOT),(MACHINE,DAEMON,"bad")):
            with self.assertRaises(Hold):
                h.identity(*args)

    def test_live_observation_rejects_reboot(self):
        with patch.object(h,"read_id",side_effect=[MACHINE,BOOT,MACHINE,BOOT]):
            self.assertEqual(h.observe_host(Mock(return_value=DAEMON)),h.identity(MACHINE,DAEMON,BOOT))
        with patch.object(h,"read_id",side_effect=[MACHINE,BOOT,MACHINE,BOOT.replace("9012","9013")]):
            with self.assertRaises(Hold):
                h.observe_host(Mock(return_value=DAEMON))

    def test_offline_unoccupied_cloud_volume(self):
        dep="a"*32
        volume=f"{PROJECT}-{dep}-pg18"
        command=Mock(return_value="Database system identifier: "+SYSTEM+"\nDatabase cluster state: shut down")
        self.assertEqual(offline.observe_clean_cluster(volume,"sha256:"+"b"*64,Mock(return_value={}),
                         command,deployment_id=dep,preprovisioned=True),SYSTEM)
        command.reset_mock()
        for opts,inventory in (({},{}),({"preprovisioned":True},{"postgres":"running"})):
            with self.assertRaises(Hold):
                offline.observe_clean_cluster(volume,"sha256:"+"b"*64,Mock(return_value=inventory),
                            command,deployment_id=dep,**opts)
        command.assert_not_called()


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key=self.root/"key"
        self.pub=self.root/"public"
        self.ssl("genpkey","-algorithm","ED25519","-out",str(self.key))
        self.ssl("pkey","-in",str(self.key),"-pubout","-outform","DER","-out",str(self.pub))
        self.public=self.pub.read_bytes()
        self.pin=h.trust.sha(self.public)
        self.host=h.identity(MACHINE,DAEMON,BOOT)
        self.expected=dict(host_sha256=self.host["host_sha256"],release_sha256="1"*64,
                           database_sha256="2"*64,manifest_sha256="3"*64,deployment_id="4"*32,
                           transaction_id="5"*32,previous_transaction_id=None,operation="install_preprovisioned")
        self.evidence={k:str(i+1)*64 for i,k in enumerate(h.EVIDENCE)}
        self.evidence["database_baseline_sha256"]=self.expected["database_sha256"]

    def ssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def sign(self,**changes):
        data=dict(schema=h.SCHEMA,**self.expected,boot_sha256=self.host["boot_sha256"],
                  system_identifier=SYSTEM,evidence=self.evidence,issued_at=NOW-1,expires_at=NOW+60)|changes
        raw=json.dumps(data).encode()
        src,sig=self.root/"raw",self.root/"sig"
        src.write_bytes(raw)
        self.ssl("pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig))
        return raw,sig.read_bytes()

    def check(self,permit=None,**changes):
        raw,sig=permit or self.sign()
        args=dict(expected=self.expected,boot_sha256=self.host["boot_sha256"],
                  system_id=SYSTEM,evidence=self.evidence,now=NOW)|changes
        return h.verify(raw,sig,self.public,self.pin,**args)

    def test_real_signature_not_claim_of_external_truth(self):
        result=self.check()
        self.assertEqual(result["state"],"custody_signature_verified")
        self.assertFalse(result["external_fence_verified"])
        self.assertFalse(result["restore_verified"])
        self.assertFalse(result["production_ready"])

    def test_wrong_binding_expiry_and_digest(self):
        raw,sig=self.sign()
        for permit in ((raw+b" ",sig),self.sign(transaction_id="6"*32),self.sign(expires_at=NOW),
                       self.sign(issued_at=NOW+1),self.sign(expires_at=NOW+901),
                       self.sign(evidence=dict(self.evidence,backup_pair_sha256="f"*64))):
            with self.assertRaises(Hold):
                self.check(permit)
        for changes in (dict(boot_sha256="f"*64),dict(system_id="1234567890123456788"),
                        dict(evidence=dict(self.evidence,restore_report_sha256="0"*64))):
            with self.assertRaises(Hold):
                self.check(**changes)


if __name__=="__main__":
    unittest.main()
