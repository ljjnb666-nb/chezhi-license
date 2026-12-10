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


if __name__=="__main__":
    unittest.main()
