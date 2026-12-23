import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from compose_plan import Hold
import release_trust as r

COMMIT="a"*40


class TrustTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.bundle=self.root/"bundle"
        self.bundle.mkdir()
        for name in r.FILES:
            path=self.bundle/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text("fixture:"+name)
        self.key=self.root/"key.pem"
        self.pub=self.root/"public.der"
        self.run_ssl("genpkey","-algorithm","ED25519","-out",str(self.key))
        self.run_ssl("pkey","-in",str(self.key),"-pubout","-outform","DER","-out",str(self.pub))
        self.data={"schema":r.SCHEMA,"source_commit":COMMIT,"sequence":5,"platform":"linux/amd64",
                   "images":{role:{"reference":role.replace("_","-")+"@sha256:"+str(i)*64,
                                   "image_id":"sha256:"+format(i+6,"x")*64}
                             for i,role in enumerate(r.ROLES,1)},
                   "files":{name:r.sha((self.bundle/name).read_bytes()) for name in r.FILES}}
        self.manifest={"images":{role:self.data["images"][role]["reference"] for role in r.plan.SERVICES}}
        self.sign()

    def run_ssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def sign(self):
        self.raw=json.dumps(self.data,separators=(",",":")).encode()
        src=self.root/"release"
        sig=self.root/"signature"
        src.write_bytes(self.raw)
        self.run_ssl("pkeyutl","-sign","-inkey",str(self.key),"-rawin","-in",str(src),"-out",str(sig))
        self.signature=sig.read_bytes()

    def check(self,**overrides):
        key=self.pub.read_bytes()
        args=dict(raw=self.raw,signature=self.signature,key=key,expected_key=r.sha(key),
                  expected_commit=COMMIT,minimum_sequence=5,root=self.bundle)
        return r.verify_bundle(**(args|overrides))

    def test_real_ed25519_and_exact_files(self):
        self.assertEqual(self.check(),self.data)

    def test_modified_bytes_signature_and_wrong_pin(self):
        for override in (dict(raw=self.raw+b" "),dict(signature=b"\0"*64),dict(expected_key="0"*64)):
            with self.subTest(keys=list(override)),self.assertRaises(Hold):
                self.check(**override)

    def test_signed_rollback_or_wrong_source_rejected(self):
        with self.assertRaisesRegex(Hold,"release_sequence_rollback"):
            self.check(minimum_sequence=6)
        with self.assertRaises(Hold):
            self.check(expected_commit="b"*40)

    def test_controller_file_changed_or_symlink(self):
        path=self.bundle/r.FILES[0]
        original=path.read_bytes()
        path.write_bytes(b"tampered")
        with self.assertRaises(Hold):
            self.check()
        target=self.root/"foreign"
        target.write_bytes(original)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises(Hold):
            self.check()

    def test_signed_extra_role_and_missing_worker_rejected(self):
        del self.data["images"]["paired_backup"]
        self.sign()
        with self.assertRaises(Hold):
            self.check()

    def test_local_exact_image_identity_and_runtime_binding(self):
        data=self.check()
        calls=[]
        def command(args):
            calls.append(args)
            item=next(v for v in data["images"].values() if v["reference"]==args[-1])
            return json.dumps({"id":item["image_id"],"digests":[item["reference"]],"os":"linux","arch":"amd64"})
        r.verify_local(data,self.manifest,command)
        self.assertEqual(len(calls),6)
        with self.assertRaises(Hold):
            r.verify_local(data,self.manifest,lambda _:None)
        wrong={"images":self.manifest["images"]|{"origin":"foreign@sha256:"+"f"*64}}
        with self.assertRaises(Hold):
            r.verify_local(data,wrong,command)

    def test_signed_unknown_file_and_tag_rejected(self):
        self.data["files"]["unexpected.py"]="f"*64
        self.sign()
        with self.assertRaises(Hold):
            self.check()
        del self.data["files"]["unexpected.py"]
        self.data["images"]["origin"]["reference"]="origin:latest"
        self.sign()
        with self.assertRaises(Hold):
            self.check()


if __name__=="__main__":
    unittest.main()
