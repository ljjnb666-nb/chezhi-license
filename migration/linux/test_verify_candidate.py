import io
import struct
import unittest
import warnings
import zipfile

import verify_candidate as v

COMMIT = "a" * 40


def fixture(change=None, omit=None, extra=None, duplicate=False, bad_manifest=False,
            symlink=False):
    elf = bytearray(64)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", elf, 16, 2, 62, 1)
    files = {name: bytes(elf) if name in v.BINARIES else b"fixture\n" for name in v.FILES}
    files["NOTICE"] = v.NOTICE
    files["source-commit.txt"] = (COMMIT + "\n").encode()
    if change:
        files.update(change)
    manifest = "".join(v.sha(data) + "  ./" + name + "\n"
                       for name, data in sorted(files.items()))
    if bad_manifest:
        manifest += "0" * 64 + "  ./NOTICE\n"
    if omit:
        del files[omit]
    if extra:
        files[extra] = b"unexpected\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            if symlink and name == "NOTICE":
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                z.writestr(info, data)
            else:
                z.writestr(name, data)
        z.writestr(v.MANIFEST, manifest)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                z.writestr("NOTICE", v.NOTICE)
    return buf.getvalue()


class CandidateTest(unittest.TestCase):
    def check(self, raw, **kwargs):
        return v.verify(raw, kwargs.get("digest", v.sha(raw)),
                        kwargs.get("commit", COMMIT))

    def test_valid_not_authorization(self):
        result = self.check(fixture())
        self.assertEqual(result["files"], 20)
        self.assertFalse(result["deployment_authorized"])
        self.assertFalse(result["signature_verified"])

    def test_external_digest(self):
        with self.assertRaisesRegex(v.Reject, "archive_digest"):
            self.check(fixture(), digest="0" * 64)

    def test_actual_checkout(self):
        with self.assertRaisesRegex(v.Reject, "source_commit"):
            self.check(fixture(), commit="b" * 40)

    def test_inventory(self):
        for raw in (fixture(omit="NOTICE"), fixture(extra="../escape"),
                    fixture(extra="secret.key"), fixture(duplicate=True)):
            with self.assertRaisesRegex(v.Reject, "archive_inventory"):
                self.check(raw)

    def test_manifest(self):
        with self.assertRaisesRegex(v.Reject, "manifest_inventory"):
            self.check(fixture(bad_manifest=True))

    def test_symlink(self):
        with self.assertRaisesRegex(v.Reject, "archive_entry_type"):
            self.check(fixture(symlink=True))

    def test_architecture(self):
        with self.assertRaisesRegex(v.Reject, "native_architecture"):
            self.check(fixture(change={"resolve-jwks": b"not ELF"}))

    def test_notice(self):
        with self.assertRaisesRegex(v.Reject, "candidate_notice"):
            self.check(fixture(change={"NOTICE": b"approved\n"}))

    def test_inner_digest(self):
        original = fixture()
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(original)) as src, zipfile.ZipFile(buf, "w") as dst:
            for name in src.namelist():
                dst.writestr(name, b"changed\n" if name == "NOTICE" else src.read(name))
        with self.assertRaisesRegex(v.Reject, "entry_digest"):
            self.check(buf.getvalue())


if __name__ == "__main__":
    unittest.main()
