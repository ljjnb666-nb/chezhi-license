import json
import unittest

from compose_plan import Hold
import database_identity as d


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.data={"database":"chezhi","system_identifier":"7654321098765432100","database_oid":"16384",
                   "generation":2,"mode":"server","binding_matches":True,"postgres_major":18,
                   "schema_version":12,"namespace":"a"*64,"signing_scope":"b"*64,
                   "signing_public_key":"c"*64,"signing_history_matches":True}
        self.expected=d.digest(self.data)

    def test_canonical_digest_independent_of_json_order(self):
        raw=json.dumps(dict(reversed(list(self.data.items()))))
        self.assertEqual(d.verify(raw,self.expected),self.data)

    def test_replacement_cluster_database_generation_namespace(self):
        for key,value in (("system_identifier","7654321098765432101"),("database_oid","16385"),
                          ("generation",3),("namespace","b"*64),("signing_scope","d"*64),("signing_public_key","e"*64)):
            with self.subTest(key=key),self.assertRaisesRegex(Hold,"database_identity_changed"):
                d.verify(json.dumps(self.data|{key:value}),self.expected)

    def test_unbound_or_wrong_version(self):
        for key,value in (("binding_matches",False),("mode","test"),("schema_version",11),
                          ("postgres_major",17),("generation",True),("namespace","0"*64),
                          ("database_oid","4294967296"),("database","foreign"),("signing_history_matches",False),
                          ("signing_scope","0"*64),("signing_public_key","invalid")):
            with self.subTest(key=key),self.assertRaises(Hold):
                d.parse(json.dumps(self.data|{key:value}))

    def test_invalid_shape_duplicate_and_untrusted_digest(self):
        for raw in ("{}",json.dumps(self.data)[:-1]+',"generation":2}',"x"*4097,"null"):
            with self.subTest(raw=raw[:30]),self.assertRaises(Hold):
                d.parse(raw)
        with self.assertRaises(Hold):
            d.verify(json.dumps(self.data),"not-a-digest")


if __name__=="__main__":
    unittest.main()
