import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import compose_plan as p
import release_trust as r
import private_deployment_contract as v
from test_compose_plan import PlanTests
from test_release_trust import TrustTests, COMMIT


class PrivateContractTests(unittest.TestCase):
    def manifest(self):
        m = PlanTests().manifest()
        m["schema"] = v.SCHEMA
        m["images"]["private_unix"] = "private-unix@sha256:"+"9"*64
        m["private_admin"] = dict(mode="mtls-unix-ssh", peer_uid=26090, peer_gid=26091,
                                  client_ca_sha256="a"*64, client_pin_sha256="b"*64)
        return m

    def test_manifest_and_no_v1_fallback(self):
        m = self.manifest()
        self.assertEqual(v.validate_manifest(json.dumps(m)), m)
        with self.assertRaises(p.Hold):
            p.validate(json.dumps(m))
        with self.assertRaises(p.Hold):
            v.validate_manifest(json.dumps(PlanTests().manifest()))
        env = v.compose_environment(m)
        self.assertEqual(env["CHEZHI_PRIVATE_PEER_UID"], "26090")
        self.assertEqual(env["CHEZHI_PRIVATE_UNIX_IMAGE"], m["images"]["private_unix"])
        self.assertFalse(v.report()["deployment_authorized"])

    def test_manifest_negative_matrix(self):
        for change in (
            lambda m: m["images"].pop("private_unix"),
            lambda m: m["images"].update(private_unix=m["images"]["origin"]),
            lambda m: m["images"].update(private_unix="private-unix:latest"),
            lambda m: m["hosts"].update(admin=v.PHONE_HOST),
            lambda m: m["private_admin"].update(mode="access"),
            lambda m: m["private_admin"].update(peer_uid=0),
            lambda m: m["private_admin"].update(peer_gid=65534),
            lambda m: m["private_admin"].update(peer_uid=True),
            lambda m: m["private_admin"].update(client_pin_sha256="0"*64),
            lambda m: m["private_admin"].update(fallback=True),
            lambda m: m["inputs"].update(admin_gateway=v.SOCKET_DIR),
            lambda m: m["inputs"].update(admin_gateway="/run"),
            lambda m: m["inputs"].update(admin_gateway="/private/$ENV"),
        ):
            m = self.manifest()
            change(m)
            with self.assertRaises(p.Hold):
                v.validate_manifest(json.dumps(m))
        with self.assertRaises(p.Hold):
            v.validate_manifest('{"schema":"v1","schema":"v2"}')

    def test_actual_compose_config_when_required(self):
        if os.environ.get("CHEZHI_REQUIRE_PRIVATE_COMPOSE") != "1":
            self.skipTest("explicit hosted Compose render gate")
        here = Path(__file__).resolve().parent
        m = self.manifest()
        cmd = ["docker", "compose", "--env-file", "/dev/null", "-f",
               str(here/"compose.runtime-candidate.yml"), "-f",
               str(here/"compose.private-admin-candidate.yml"), "--profile", "runtime",
               "--profile", "admin", "config", "--format", "json"]
        result = subprocess.run(cmd, env={"PATH":"/usr/local/bin:/usr/bin:/bin", **v.compose_environment(m)},
                                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        data = json.loads(result.stdout)
        services = data["services"]
        self.assertEqual(set(services), {k.replace("_", "-") for k in v.SERVICES})
        for service in services.values():
            self.assertFalse(service.get("ports"))
        admin = services["admin-gateway"]
        self.assertIn("-private-client-pin", admin["command"])
        self.assertNotIn("-access-config", admin["command"])
        broker = services["private-unix"]
        self.assertEqual(broker["network_mode"], "service:postgres")
        self.assertEqual(broker["user"], "65535:26091")
        self.assertEqual(broker["command"], ["serve", "26090"])
        self.assertTrue(broker["read_only"])
        self.assertEqual(broker["cap_drop"], ["ALL"])
        self.assertEqual(len(broker["volumes"]), 1)
        self.assertEqual(broker["volumes"][0]["source"], v.SOCKET_DIR)
        self.assertEqual(broker["volumes"][0]["target"], v.SOCKET_DIR)
        # Compose omits the false scalar in its normalized JSON output.
        # Require the explicit source setting AND verify a positive control
        # so missing output is not interpreted as proof by itself.
        self.assertIs(broker["volumes"][0]["bind"].get("create_host_path", False), False)
        source = (here/"compose.private-admin-candidate.yml").read_text()
        self.assertEqual(source.count("create_host_path: false"), 2)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory)/"private.yml"
            changed.write_text(source.replace("create_host_path: false", "create_host_path: true"))
            alternate = [str(changed) if arg == str(here/"compose.private-admin-candidate.yml") else arg
                         for arg in cmd]
            control = subprocess.run(alternate, env={"PATH":"/usr/local/bin:/usr/bin:/bin", **v.compose_environment(m)},
                                     check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            self.assertIs(json.loads(control.stdout)["services"]["private-unix"]["volumes"][0]["bind"]["create_host_path"], True)
        print("L4_PRIVATE_V2_REAL_COMPOSE_CONFIG PASS")


class PrivateReleaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = TrustTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        f.data["schema"] = v.RELEASE
        f.data["images"]["private_unix"] = {"reference":"private-unix@sha256:"+"9"*64,
                                           "image_id":"sha256:"+"e"*64}
        for name in v.EXTRA_FILES:
            path = f.bundle/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixture:"+name).encode())
            f.data["files"][name] = r.sha(path.read_bytes())
        f.sign()

    def check(self):
        f = self.fixture
        key = f.pub.read_bytes()
        return v.verify_bundle(f.raw, f.signature, key, r.sha(key), COMMIT, 5, f.bundle)

    def test_real_signature_and_new_file_inventory(self):
        self.assertEqual(self.check(), self.fixture.data)
        with self.assertRaises(p.Hold):
            self.fixture.check()
        (self.fixture.bundle/v.HELPER).write_bytes(b"tamper")
        with self.assertRaises(p.Hold):
            self.check()

    def test_signed_missing_role_and_alias(self):
        f = self.fixture
        image = f.data["images"].pop("private_unix")
        f.sign()
        with self.assertRaises(p.Hold):
            self.check()
        f.data["images"]["private_unix"] = image
        image["image_id"] = f.data["images"]["origin"]["image_id"]
        f.sign()
        with self.assertRaises(p.Hold):
            self.check()

    def test_local_image_binding(self):
        data = self.check()
        m = PrivateContractTests().manifest()
        for role in v.SERVICES:
            m["images"][role] = data["images"][role]["reference"]
        calls = []
        def command(args):
            calls.append(args)
            item = next(x for x in data["images"].values() if x["reference"] == args[-1])
            return json.dumps(dict(id=item["image_id"], digests=[item["reference"]], os="linux", arch="amd64"))
        v.verify_local(data, m, command)
        self.assertEqual(len(calls), 7)
        m["images"]["private_unix"] = "foreign@sha256:"+"f"*64
        with self.assertRaises(p.Hold):
            v.verify_local(data, m, command)
