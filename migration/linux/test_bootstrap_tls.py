import unittest
from unittest.mock import patch

from compose_plan import Hold
import bootstrap_tls as t


class BootstrapTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values=t.generate()

    def test_real_distinct_pairs_and_exact_sans(self):
        t.verify(self.values)

    def test_foreign_key_rejected(self):
        with self.assertRaisesRegex(Hold,"bootstrap_tls_key_match_or_reuse"):
            t.verify(self.values|{"origin-tls-key":self.values["license-tls-key"]})

    def test_duplicate_pair_rejected_even_for_same_san(self):
        with self.assertRaisesRegex(Hold,"bootstrap_tls_key_match_or_reuse"):
            t.verify(self.values|{"license-tls-cert":self.values["origin-tls-cert"],
                                  "license-tls-key":self.values["origin-tls-key"]})

    def test_wrong_hostname_pair_rejected(self):
        with self.assertRaisesRegex(Hold,"bootstrap_tls_exact_san"):
            t.verify(self.values|{"origin-tls-cert":self.values["admin-tls-cert"],
                                  "origin-tls-key":self.values["admin-tls-key"]})

    def test_missing_and_concatenated_pem_rejected(self):
        values=self.values.copy()
        del values["origin-tls-cert"]
        with self.assertRaises(Hold):
            t.verify(values)
        with self.assertRaises(Hold):
            t.verify(self.values|{"origin-tls-cert":self.values["origin-tls-cert"]*2})

    def test_insufficient_remaining_lifetime_holds(self):
        with patch.object(t,"MIN_REMAINING",3*86400):
            with self.assertRaises(Hold):
                t.verify(self.values)


if __name__=="__main__":
    unittest.main()
