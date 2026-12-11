import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

import compose_plan as p


class PlanTests(unittest.TestCase):
    def manifest(self):
        identity = "a"*32
        return dict(schema=p.SCHEMA, project=p.PROJECT, deployment_id=identity,
                    pg_volume=f"{p.PROJECT}-{identity}-pg18",
                    images={role: role.replace("_","-")+"@sha256:"+str(i)*64 for i,role in enumerate(p.SERVICES,1)},
                    hosts={"license":"license.example.invalid","admin":"admin.example.invalid"},
                    inputs={role:"/private/"+role for role in p.INPUTS})

    def test_valid_contract(self):
        data=self.manifest()
        self.assertEqual(p.validate(json.dumps(data)),data)

    def test_strict_contract(self):
        for field,value in (("project","foreign"),("deployment_id","../escape"),
                            ("pg_volume","foreign"),("secret","not allowed")):
            data=self.manifest()
            data[field]=value
            with self.assertRaises(p.Hold):
                p.validate(json.dumps(data))
        for field,value in (("images",dict.fromkeys(p.SERVICES,"postgres:latest")),
                            ("hosts",{"license":"127.0.0.1","admin":"admin.example.invalid"}),
                            ("hosts",{"license":"same.example.invalid","admin":"same.example.invalid"}),
                            ("inputs",dict.fromkeys(p.INPUTS,"/private/shared")),
                            ("inputs",{**self.manifest()["inputs"],"origin":"/private/../escape"})):
            data=self.manifest()
            data[field]=value
            with self.assertRaises(p.Hold):
                p.validate(json.dumps(data))
        with self.assertRaises(p.Hold):
            p.validate('{"project":"foreign","project":"chezhi-cloud"}')

    def test_manifest_digest_permissions_and_links(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"manifest.json"
            raw=json.dumps(self.manifest()).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            digest=hashlib.sha256(raw).hexdigest()
            self.assertEqual(p.read_manifest(str(path),digest),self.manifest())
            with self.assertRaises(p.Hold):
                p.read_manifest(str(path),"0"*64)
            path.chmod(0o644)
            with self.assertRaises(p.Hold):
                p.read_manifest(str(path),digest)
            path.chmod(0o600)
            link=path.with_name("link")
            link.symlink_to(path)
            with self.assertRaises(p.Hold):
                p.read_manifest(str(link),digest)

    def inventory(self, data, *, existing="", bad_image=False, bad_volume=False, users=""):
        calls=[]
        def command(args):
            calls.append(args)
            if args[:2]==["image","inspect"]:
                return json.dumps(dict(digests=[] if bad_image else [args[-1]],os="linux",arch="amd64"))
            if args[:2]==["volume","inspect"]:
                return json.dumps(dict(name=data["pg_volume"],driver="local",scope="local",options=None,
                   labels={"com.chezhi.deployment-id":"b"*32 if bad_volume else data["deployment_id"],
                           "com.chezhi.volume-role":"postgres18"}))
            if args[:2]==["ps","-aq"]:
                if args[-1]=="volume="+data["pg_volume"]:
                    self.assertEqual(args,["ps","-aq","--no-trunc","--filter","volume="+data["pg_volume"]])
                    return users
                return existing
            self.fail("unexpected command")
        return command,calls

    def test_inventory_never_authorizes_deployment(self):
        data=self.manifest()
        command,calls=self.inventory(data)
        report=p.assess(data,command,lambda *_:True)
        self.assertEqual(report["state"],"inventory_pass")
        self.assertFalse(report["deployment_authorized"])
        self.assertFalse(report["production_ready"])
        self.assertIn("database_identity",report["remaining_gates"])
        self.assertEqual(len(calls),7)
        self.assertNotIn(data["deployment_id"],json.dumps(report))
        self.assertNotIn(data["hosts"]["admin"],json.dumps(report))

    def test_inventory_denials(self):
        data=self.manifest()
        for kwargs in (dict(bad_image=True),dict(bad_volume=True),dict(existing="existing"),dict(existing=None)):
            command,_=self.inventory(data,**kwargs)
            self.assertEqual(p.assess(data,command,lambda *_:True)["state"],"hold")
        command,_=self.inventory(data)
        self.assertEqual(p.assess(data,command,lambda *_:False)["state"],"hold")
        self.assertEqual(p.assess(data,lambda _:None,lambda *_:True)["state"],"hold")

    def test_volume_users_fail_closed(self):
        data=self.manifest()
        cid="a"*64
        for raw,reason in ((cid,"database_volume_already_referenced"),
                           (None,"volume_users_inventory_unavailable"),
                           ("short","volume_users_inventory_unavailable"),
                           (cid+"\n"+cid,"volume_users_inventory_unavailable")):
            with self.subTest(raw=raw):
                command,_=self.inventory(data,users=raw)
                report=p.assess(data,command,lambda *_:True)
                self.assertEqual(report["state"],"hold")
                self.assertIn(reason,report["blockers"])
                self.assertFalse(report["deployment_authorized"])
                self.assertNotIn(cid,json.dumps(report))

    def test_directory_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            # Use the test runner identity; production uses fixed service identities.
            old=p.INPUTS["license_gateway"]
            p.INPUTS["license_gateway"]=(os.getuid(),old[1])
            try:
                for name in old[1]:
                    target=path/name
                    target.write_text("fixture")
                    target.chmod(0o600)
                if os.getuid()!=os.getgid():
                    self.skipTest("fixture needs matching uid/gid")
                self.assertTrue(p.protected_inputs("license_gateway",str(path)))
                target.chmod(0o644)
                self.assertFalse(p.protected_inputs("license_gateway",str(path)))
                target.chmod(0o600)
                (path/"foreign").write_text("unexpected")
                self.assertFalse(p.protected_inputs("license_gateway",str(path)))
            finally:
                p.INPUTS["license_gateway"]=old


    def test_admin_access_config_exact_permissions_and_size(self):
        with tempfile.TemporaryDirectory() as directory:
            if os.getuid()!=os.getgid():
                self.skipTest("fixture needs matching uid/gid")
            path=Path(directory)
            old=p.INPUTS["admin_gateway"]
            p.INPUTS["admin_gateway"]=(os.getuid(),old[1])
            try:
                for name in old[1]:
                    item=path/name
                    item.write_text("fixture")
                    item.chmod(0o600)
                self.assertTrue(p.protected_inputs("admin_gateway",str(path)))
                access=path/"access.conf"
                access.chmod(0o400)
                self.assertFalse(p.protected_inputs("admin_gateway",str(path)))
                access.chmod(0o600)
                access.write_bytes(b"x"*1025)
                self.assertFalse(p.protected_inputs("admin_gateway",str(path)))
            finally:
                p.INPUTS["admin_gateway"]=old


if __name__ == "__main__":
    unittest.main()
