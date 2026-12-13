import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from compose_plan import Hold
import release_trust as trust
import migration_handoff_evidence as handoff

NOW = 1800000000


class MigrationHandoffEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = {}
        for name in ("source", "approval", "foreign"):
            key = self.root / (name + ".pem")
            pub = self.root / (name + ".der")
            self.ssl("genpkey", "-algorithm", "ED25519", "-out", str(key))
            self.ssl("pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(pub))
            self.keys[name] = (key, pub.read_bytes())
        self.expected = {name: format(i + 1, "064x") for i, name in enumerate(handoff.DIGESTS)}
        self.expected.update(transaction_id="a"*32, source_generation=17, target_generation=18)

    def ssl(self, *args):
        subprocess.run(["/usr/bin/openssl", *args], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)

    def sign_raw(self, name, raw):
        key, pub = self.keys[name]
        src, sig = self.root / "input", self.root / "signature"
        src.write_bytes(raw)
        self.ssl("pkeyutl", "-sign", "-inkey", str(key), "-rawin",
                 "-in", str(src), "-out", str(sig))
        return raw, sig.read_bytes(), pub, trust.sha(pub)

    def pair(self, receipt_changes=None, permit_changes=None, source="source", approval="approval"):
        receipt = dict(schema=handoff.RECEIPT, **self.expected, issued_at=NOW-10, expires_at=NOW+90)
        receipt.update(receipt_changes or {})
        first = self.sign_raw(source, json.dumps(receipt).encode())
        permit = dict(schema=handoff.PERMIT, **self.expected, issued_at=NOW-5,
                      expires_at=NOW+60, source_receipt_sha256=trust.sha(first[0]))
        permit.update(permit_changes or {})
        second = self.sign_raw(approval, json.dumps(permit).encode())
        return first, second

    def verify(self, pair=None, expected=None, now=NOW):
        first, second = pair or self.pair()
        return handoff.verify(*first, *second, self.expected if expected is None else expected, now)

    def test_two_real_signatures_do_not_authorize_activation(self):
        pair = self.pair()
        result = self.verify(pair)
        self.assertEqual(result["state"], "evidence_verified_only")
        for name in ("source_fenced", "permit_consumed", "activation_authorized", "production_ready"):
            self.assertIs(result[name], False)
        self.assertEqual(self.verify(pair), result)  # no durable consumption claim

    def test_all_context_fields_bound(self):
        for field in handoff.CONTEXT:
            value = self.expected[field]
            changed = value + 1 if type(value) is int else "f"*len(value)
            for side in ("receipt", "permit"):
                with self.subTest(field=field, side=side), self.assertRaises(Hold):
                    kwargs = {side+"_changes": {field: changed}}
                    self.verify(self.pair(**kwargs))

    def test_distinct_authorities_and_license_key_separation(self):
        with self.assertRaises(Hold):
            self.verify(self.pair(approval="source"))
        self.expected["signing_public_key_sha256"] = trust.sha(self.keys["source"][1][12:])
        with self.assertRaises(Hold):
            self.verify()
        self.expected["signing_public_key_sha256"] = trust.sha(self.keys["approval"][1][12:])
        with self.assertRaises(Hold):
            self.verify()

    def test_wrong_pin_tampering_and_receipt_substitution(self):
        first, second = self.pair()
        with self.assertRaises(Hold):
            self.verify((first, (*second[:3], trust.sha(self.keys["foreign"][1]))))
        with self.assertRaises(Hold):
            self.verify(((first[0]+b" ", *first[1:]), second))
        with self.assertRaises(Hold):
            self.verify((first, (second[0], bytes(64), *second[2:])))
        another, _ = self.pair(receipt_changes={"issued_at": NOW-11})
        with self.assertRaises(Hold):
            self.verify((another, second))

    def test_windows_and_schema_fail_closed(self):
        for changes in ({"expires_at": NOW}, {"issued_at": NOW+1},
                        {"expires_at": NOW+901}, {"issued_at": True},
                        {"issued_at": NOW-11}, {"expires_at": NOW+91},
                        {"schema": handoff.RECEIPT}, {"unknown": 1}):
            with self.subTest(changes=changes), self.assertRaises(Hold):
                self.verify(self.pair(permit_changes=changes))
        with self.assertRaises(Hold):
            self.verify(now=NOW+60)

    def test_alias_generation_and_duplicate_keys_rejected(self):
        pair = self.pair()
        for patch in ({"target_host_sha256": self.expected["source_host_sha256"]},
                      {"target_database_sha256": self.expected["source_database_sha256"]},
                      {"target_generation": 19}, {"source_generation": True},
                      {"signing_scope": "0"*64}, {"transaction_id": "0"*32}):
            with self.subTest(patch=patch), self.assertRaises(Hold):
                self.verify(pair, expected=dict(self.expected, **patch))
        first, second = pair
        duplicate = first[0][:-1]+b', "schema": "chezhi.cloud.migration-source-receipt.v1"}'
        with self.assertRaises(Hold):
            self.verify((self.sign_raw("source", duplicate), second))
        with self.assertRaises(Hold):
            self.verify(((b"x"*8193, *first[1:]), second))


if __name__ == "__main__":
    unittest.main()
