from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from compose_plan import Hold
import upgrade_backup_gate as g

BINDING = ("a"*32,"b"*32,"c"*64)
SYSTEM = "7654321098765432100"
FROZEN = 1796600000
NOW = FROZEN+30


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.id = datetime.fromtimestamp(FROZEN+1,timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+BINDING[0][:16]
        self.pair = self.root/self.id
        self.pair.mkdir(mode=0o700)
        self.entries = []
        for name in g.transfer.LIMITS:
            content = ("fixture-"+name).encode()
            path = self.pair/name
            path.write_bytes(content)
            path.chmod(0o600)
            self.entries.append({"name":name,"bytes":len(content),"sha256":hashlib.sha256(content).hexdigest()})
        self.manifest = {"version":1,"id":self.id,"database":"chezhi","created_utc":
                         datetime.fromtimestamp(FROZEN+2,timezone.utc).isoformat().replace("+00:00","Z"),
                         "files":self.entries}
        self.publish()

    def publish(self):
        raw = json.dumps(self.manifest,separators=(",",":")).encode()
        p = self.pair/"manifest.json"
        p.write_bytes(raw)
        p.chmod(0o600)
        self.sha = hashlib.sha256(raw).hexdigest()

    def check(self, **overrides):
        args = dict(root=self.root,pair_id=self.id,expected=self.sha,binding=BINDING,
                    system_id=SYSTEM,observed_system_id=SYSTEM,frozen_at=FROZEN,now=NOW,owner=os.geteuid())
        return g.verify(**(args|overrides))

    def test_exact_pair_produces_local_evidence_only(self):
        result = self.check()
        self.assertEqual(result["state"],"local_pair_verified")
        self.assertFalse(result["restore_verified"])
        self.assertFalse(result["deployment_authorized"])
        self.assertNotIn(SYSTEM,json.dumps(result))
        self.assertEqual(self.check(),result)
        other = self.check(binding=(BINDING[0],"d"*32,BINDING[2]))
        self.assertNotEqual(other["evidence_sha256"],result["evidence_sha256"])

    def test_wrong_transaction_or_db_or_digest(self):
        for args in (dict(binding=("f"*32,*BINDING[1:])),dict(observed_system_id="7654321098765432101"),
                     dict(expected="f"*64)):
            with self.subTest(args=args), self.assertRaises(Hold):
                self.check(**args)

    def test_stale_or_future_or_clock_rollback(self):
        for args in (dict(frozen_at=FROZEN+2),dict(now=FROZEN),dict(now=FROZEN+601),dict(now=FROZEN-1)):
            with self.subTest(args=args), self.assertRaises(Hold):
                self.check(**args)

    def test_tampered_payload(self):
        (self.pair/"database.dump").write_bytes(b"tampered")
        with self.assertRaises(Hold):
            self.check()

    def test_extra_partial_and_insecure_mode(self):
        p = self.root/".partial-leftover"
        p.mkdir()
        with self.assertRaises(Hold):
            self.check()
        p.rmdir()
        (self.pair/"vault.archive").chmod(0o644)
        with self.assertRaises(Hold):
            self.check()

    def test_symlink_and_hardlink_denied(self):
        p = self.pair/"vault.archive"
        target = self.root.parent/(self.root.name+"-foreign")
        target.write_bytes(p.read_bytes())
        self.addCleanup(target.unlink)
        p.unlink()
        p.symlink_to(target)
        with self.assertRaises(OSError):
            self.check()
        p.unlink()
        os.link(target,p)
        p.chmod(0o600)
        with self.assertRaises(Hold):
            self.check()

    def test_manifest_db_and_time_mismatch(self):
        self.manifest["database"]="foreign"
        self.publish()
        with self.assertRaises(Hold):
            self.check()
        self.manifest["database"]="chezhi"
        self.manifest["created_utc"]="2020-01-01T00:00:00Z"
        self.publish()
        with self.assertRaises(Hold):
            self.check()


if __name__ == "__main__":
    unittest.main()
