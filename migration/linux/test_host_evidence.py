import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import host_evidence as h
from compose_plan import Hold

ID="a"*64
IMAGE="sha256:"+"b"*64
SYSTEM="1234567890123456789"


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.pins={}
        identity=dict(database="chezhi",system_identifier=SYSTEM,database_oid="16384",generation=1,
                      mode="server",binding_matches=True,postgres_major=18,schema_version=12,
                      namespace="1"*64,signing_scope="2"*64,signing_public_key="3"*64,
                      signing_history_matches=True)
        for field,name in h.EVIDENCE_FILES.items():
            raw=json.dumps(identity).encode() if field=="database_baseline_sha256" else b"reviewed "+name.encode()
            path=self.root/name
            path.write_bytes(raw)
            path.chmod(0o600)
            self.pins[field]=h.db.digest(identity) if field=="database_baseline_sha256" else h.trust.sha(raw)

    def test_independent_pins_and_db_baseline(self):
        self.assertTrue(h.verify_evidence(self.root,self.pins,SYSTEM))
        with self.assertRaises(Hold):
            h.verify_evidence(self.root,self.pins,"9876543210123456789")
        path=self.root/"restore-report.json"
        path.write_bytes(b"changed")
        with self.assertRaises(Hold):
            h.verify_evidence(self.root,self.pins,SYSTEM)

    def test_extra_missing_public_or_symlink_evidence_rejected(self):
        path=self.root/"retained-keys.json"
        raw=path.read_bytes()
        path.chmod(0o644)
        with self.assertRaises(Hold):
            h.verify_evidence(self.root,self.pins,SYSTEM)
        path.unlink()
        with self.assertRaises(Hold):
            h.verify_evidence(self.root,self.pins,SYSTEM)
        path.symlink_to(self.root/"pair-manifest.json")
        with self.assertRaises((Hold,OSError)):
            h.verify_evidence(self.root,self.pins,SYSTEM)
        path.unlink()
        path.write_bytes(raw)
        path.chmod(0o600)
        (self.root/"unexpected").write_bytes(b"x")
        with self.assertRaises(Hold):
            h.verify_evidence(self.root,self.pins,SYSTEM)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.paths={}
        self.pins={}
        for role in h.CA_ROLES:
            path=self.root/(role+".pem")
            raw=b"-----BEGIN CERTIFICATE-----\nfixture-"+role.encode()+b"\n-----END CERTIFICATE-----\n"
            path.write_bytes(raw)
            path.chmod(0o444)
            self.paths[role]=str(path)
            self.pins[role]=h.trust.sha(raw)
        self.hosts=dict(license="license.fixture.invalid",admin="admin.fixture.invalid")

    def probe(self,command):
        return h.probe_routes(ID,IMAGE,self.hosts,self.paths,self.pins,command)

    def test_fixed_negative_routes_and_restricted_container(self):
        command=Mock(side_effect=["404","403","404","404","404"])
        self.assertTrue(self.probe(command))
        self.assertEqual(command.call_count,5)
        for call in command.call_args_list:
            args=call.args[0]
            self.assertEqual(args[:4],["run","--rm","--pull","never"])
            self.assertIn("container:"+ID,args)
            self.assertIn("--read-only",args)
            self.assertIn("65534:65534",args)
            self.assertIn("--cacert",args)
            self.assertNotIn("-k",args)
            self.assertNotIn("--privileged",args)
            self.assertNotIn("--location",args)
        self.assertIn("Host: "+h.FOREIGN,command.call_args_list[2].args[0])

    def test_fail_closed_wrong_http_status_or_changed_ca(self):
        command=Mock(side_effect=["404","200"])
        self.assertFalse(self.probe(command))
        self.assertEqual(command.call_count,2)
        path=Path(self.paths["license"])
        path.chmod(0o644)
        path.write_bytes(b"replaced")
        command.reset_mock()
        with self.assertRaises(Hold):
            self.probe(command)
        command.assert_not_called()

    def test_untrusted_route_and_image_rejected(self):
        for image,route in (("admin:latest","/login"),(IMAGE,"/arbitrary")):
            with self.assertRaises(Hold):
                h.probe_args(ID,image,self.paths["admin"],self.hosts["admin"],"admin",route)


if __name__=="__main__":
    unittest.main()
