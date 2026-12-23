from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from compose_plan import Hold
import fresh_inputs as f

ID="a"*32


class FreshTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)

    def prepare(self,**kwargs):
        return f.prepare(str(self.path),ID,**kwargs)

    def test_requires_explicit_fresh_authority(self):
        with self.assertRaises(Hold):
            self.prepare()
        self.assertFalse((self.path/f.FINAL).exists())

    def test_repeat_keeps_exact_secrets_and_redacted_output(self):
        result=self.prepare(allow_new=True)
        original={p.name:p.read_bytes() for p in (self.path/f.FINAL).iterdir()}
        with patch.object(f,"create_staging",side_effect=AssertionError("regenerated")):
            self.assertEqual(self.prepare(),result)
            self.assertEqual(self.prepare(allow_new=True),result)
        self.assertEqual(original,{p.name:p.read_bytes() for p in (self.path/f.FINAL).iterdir()})
        self.assertFalse(result["production_ready"])
        self.assertEqual(set(result),{"state","deployment_authorized","production_ready"})

    def test_unknown_existing_final_is_never_replaced(self):
        final=self.path/f.FINAL
        final.mkdir()
        with self.assertRaises(Hold):
            self.prepare(allow_new=True)
        self.assertTrue(final.is_dir())
        self.assertFalse((self.path/f.STATE).exists())

    def test_interrupted_partial_holds_without_regeneration(self):
        with patch.object(f,"create_staging",side_effect=OSError("lost write")):
            with self.assertRaises(OSError):
                self.prepare(allow_new=True)
        with patch.object(f,"create_staging",side_effect=AssertionError("regenerated")):
            with self.assertRaisesRegex(Hold,"bootstrap_uncertain_partial"):
                self.prepare(allow_new=True)

    def test_prepared_resume_preserves_exact_files(self):
        with patch.object(f.os,"rename",side_effect=OSError("interrupted publish")):
            with self.assertRaises(OSError):
                self.prepare(allow_new=True)
        original={p.name:p.read_bytes() for p in (self.path/f.STAGING).iterdir()}
        with patch.object(f,"create_staging",side_effect=AssertionError("regenerated")):
            self.prepare()
        self.assertEqual(original,{p.name:p.read_bytes() for p in (self.path/f.FINAL).iterdir()})

    def test_lost_commit_ack_reconciles_published_bundle(self):
        save=f.save_private_json
        def interrupt(fd,record,name):
            if record["phase"]=="committed":
                raise OSError("lost commit")
            return save(fd,record,name)
        with patch.object(f,"save_private_json",side_effect=interrupt):
            with self.assertRaises(OSError):
                self.prepare(allow_new=True)
        original=(self.path/f.FINAL/"active").read_bytes()
        self.prepare()
        self.assertEqual((self.path/f.FINAL/"active").read_bytes(),original)

    def test_changed_binding_or_secret_holds(self):
        self.prepare(allow_new=True)
        with self.assertRaises(Hold):
            f.prepare(str(self.path),"b"*32,allow_new=True)
        p=self.path/f.FINAL/"active"
        p.write_bytes(b"x"*32)
        with self.assertRaisesRegex(Hold,"bootstrap_digest_mismatch"):
            self.prepare(allow_new=True)

    def test_symlink_and_extra_files_hold(self):
        self.prepare(allow_new=True)
        p=self.path/f.FINAL/"active"
        p.unlink()
        p.symlink_to(self.path/f.STATE)
        with self.assertRaises(OSError):
            self.prepare()
        p.unlink()
        p.write_bytes(b"x"*32)
        p.chmod(0o600)
        (self.path/f.FINAL/"extra").touch()
        with self.assertRaises(Hold):
            self.prepare()


    def test_ed25519_known_vector_and_bad_seed(self):
        # RFC 8032 test vector 1, not a production key.
        seed=b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n"
        public="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        self.assertEqual(f.signing_public_from_seed(seed),public)
        for raw in (b"x"*65,b"0"*64+b"\n",seed[:-1]):
            with self.subTest(length=len(raw)),self.assertRaises(Hold):
                f.signing_public_from_seed(raw)

    def test_signing_identity_requires_committed_exact_bundle(self):
        with self.assertRaises(Hold):
            f.signing_public(str(self.path),ID)
        self.prepare(allow_new=True)
        public=f.signing_public(str(self.path),ID)
        self.assertRegex(public,r"^[0-9a-f]{64}$")
        self.assertEqual(f.signing_public(str(self.path),ID),public)
        with self.assertRaises(Hold):
            f.signing_public(str(self.path),"b"*32)
        (self.path/f.FINAL/"signing-key").write_bytes(b"1"*64+b"\n")
        with self.assertRaisesRegex(Hold,"bootstrap_digest_mismatch"):
            f.signing_public(str(self.path),ID)

    def test_old_bundle_is_not_silently_extended(self):
        self.prepare(allow_new=True)
        record=self.path/f.STATE
        raw=record.read_text().replace(f.SCHEMA,"chezhi.bootstrap.secrets.v1")
        record.write_text(raw)
        with self.assertRaises(Hold):
            self.prepare(allow_new=True)
        self.assertEqual(record.read_text(),raw)


    def test_valid_replacement_tls_pair_is_not_accepted(self):
        self.prepare(allow_new=True)
        replacement=f.bootstrap_tls.generate()
        for part in ("cert","key"):
            name="origin-tls-"+part
            (self.path/f.FINAL/name).write_bytes(replacement[name])
        with patch.object(f,"create_staging",side_effect=AssertionError("regenerated")):
            with self.assertRaisesRegex(Hold,"bootstrap_digest_mismatch"):
                self.prepare(allow_new=True)

    def test_expiring_bundle_holds_without_regeneration(self):
        self.prepare(allow_new=True)
        final=self.path/f.FINAL
        original={p.name:p.read_bytes() for p in final.iterdir()}
        with patch.object(f.bootstrap_tls,"MIN_REMAINING",3*86400), \
                patch.object(f,"create_staging",side_effect=AssertionError("regenerated")):
            with self.assertRaises(Hold):
                self.prepare(allow_new=True)
        self.assertEqual(original,{p.name:p.read_bytes() for p in final.iterdir()})

    def test_v2_bundle_does_not_trigger_tls_generation(self):
        self.prepare(allow_new=True)
        record=self.path/f.STATE
        raw=record.read_text().replace(f.SCHEMA,"chezhi.bootstrap.secrets.v2")
        record.write_text(raw)
        with patch.object(f.bootstrap_tls,"generate",side_effect=AssertionError("regenerated")):
            with self.assertRaises(Hold):
                self.prepare(allow_new=True)
        self.assertEqual(record.read_text(),raw)


    def test_cluster_administrator_credential_distinct_and_private(self):
        self.prepare(allow_new=True)
        final=self.path/f.FINAL
        names=("cluster-admin-password","pg-password","runtime-password")
        values=[(final/name).read_bytes() for name in names]
        self.assertEqual(len(set(values)),3)
        for name in names:
            self.assertEqual((final/name).stat().st_mode & 0o777,0o600)
        old=self.path/f.STATE
        raw=old.read_text().replace(f.SCHEMA,"chezhi.bootstrap.secrets.v3")
        old.write_text(raw)
        with self.assertRaises(Hold):
            self.prepare(allow_new=True)


if __name__=="__main__":
    unittest.main()
