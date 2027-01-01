import copy
import json
import subprocess
import unittest
from unittest.mock import patch

import monitored_manifest as m
import cloud_monitoring_contract as monitoring
import private_deployment_contract as v
import private_runtime_adoption as adoption
import release_trust as trust
import test_private_deployment_contract as fixtures
import test_private_runtime_adoption as inventory
from compose_plan import Hold

class MonitoredManifestTests(unittest.TestCase):
    def setUp(self):
        f=fixtures.PrivateReleaseTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f.fixture
        base=fixtures.PrivateContractTests().manifest()
        for role in v.SERVICES:
            base["images"][role]=self.f.data["images"][role]["reference"]
        self.data=dict(schema=m.SCHEMA,scope=m.SCOPE,base_manifest=base,node_id="b"*32,
                       host_sha256="c"*64,release_sha256=trust.sha(self.f.raw))
        self.review=self.f.root/"review.pem"
        self.pub=self.f.root/"review.der"
        self.f.run_ssl("genpkey","-algorithm","ED25519","-out",str(self.review))
        self.f.run_ssl("pkey","-in",str(self.review),"-pubout","-outform","DER","-out",str(self.pub))
        self.sign()
    def sign(self):
        self.raw=json.dumps(self.data,separators=(",",":")).encode()
        path=self.f.root/"review-input"
        sig=self.f.root/"review-signature"
        path.write_bytes(self.raw)
        self.f.run_ssl("pkeyutl","-sign","-inkey",str(self.review),"-rawin","-in",str(path),"-out",str(sig))
        self.sig=sig.read_bytes()
    def verify(self,**overrides):
        key,pub=self.pub.read_bytes(),self.f.pub.read_bytes()
        args=dict(raw=self.raw,signature=self.sig,key=key,review_pin=trust.sha(key),
                  expected_digest=trust.sha(self.raw),expected_host="c"*64,expected_release=trust.sha(self.f.raw),
                  release_raw=self.f.raw,release_signature=self.f.signature,publisher_key=pub,publisher_pin=trust.sha(pub),
                  commit=fixtures.COMMIT,minimum_sequence=5,root=self.f.bundle,operator_pin="d"*64,custody_pin="e"*64)
        args.update(overrides)
        return m.verify(**args)
    def test_signed_profile_binding_and_no_old_manifest_fallback(self):
        p=self.verify()
        self.assertEqual(p.environment()["CHEZHI_CLOUD_OPS_MANIFEST_SHA256"],trust.sha(self.raw))
        self.assertNotEqual(trust.sha(self.raw),trust.sha(json.dumps(p.base).encode()))
        with self.assertRaises(Hold):
            v.validate_manifest(self.raw)
        context=dict(host_sha256="c"*64,release_sha256=self.data["release_sha256"],
            database_sha256="f"*64,manifest_sha256=p.manifest_sha256,deployment_id=p.base["deployment_id"],
            transaction_id="a"*32,previous_transaction_id=None,operation="install_preprovisioned")
        self.assertEqual(m.install_context(p,context),p.base)
        for overrides in (dict(manifest_sha256=trust.sha(json.dumps(p.base).encode())),
                          dict(operation="upgrade"),dict(host_sha256="a"*64),dict(previous_transaction_id="b"*32)):
            with self.assertRaises(Hold):
                m.install_context(p,dict(context,**overrides))
        for overrides in (dict(signature=b"\0"*64),dict(expected_host="d"*64),dict(expected_digest="a"*64),
                          dict(expected_release="a"*64),dict(operator_pin=trust.sha(self.pub.read_bytes())),
                          dict(minimum_sequence=6),dict(release_signature=b"\0"*64)):
            with self.assertRaises(Hold):
                self.verify(**overrides)
        original=copy.deepcopy(self.data)
        for alter in (lambda d:d.update(scope="upgrade"),lambda d:d.update(node_id="0"*32),
                      lambda d:d["base_manifest"]["private_admin"].update(peer_gid=65532),
                      lambda d:d["base_manifest"]["inputs"].update(origin="/run/chezhi-cloud-metrics/secret"),
                      lambda d:d["base_manifest"]["images"].update(origin="foreign@sha256:"+"f"*64)):
            self.data=copy.deepcopy(original)
            alter(self.data)
            self.sign()
            with self.assertRaises(Hold):
                self.verify()
        print("U3_SIGNED_MONITORED_MANIFEST_DISTINCT_BINDING PASS")
    def test_inventory_strict_projection_and_legacy_rejection(self):
        p=self.verify()
        f=inventory.PrivateAdoptionTests()
        f.setUp()
        c,n=f.c,f.n
        for role,item in c.items():
            item["Image"]=p.images[role]
        origin=c["origin"]
        pins=monitoring.expected_env(p.data["node_id"],p.base["deployment_id"],p.manifest_sha256)
        origin["Config"]["Env"] += [k+"="+value for k,value in pins.items()]
        for path in monitoring.DIRECTORIES:
            origin["Mounts"].append(dict(Type="bind",Source=path,Destination=path,RW=False,Propagation="rprivate"))
        origin["HostConfig"]["Mounts"]=[dict(Type="bind",Source=x["Source"],Target=x["Destination"],ReadOnly=True,
                                             BindOptions=dict(Propagation="rprivate")) for x in origin["Mounts"]]
        before=copy.deepcopy(c)
        self.assertEqual(m.verify_inventory(p,c,n)["lifecycle"],"running")
        self.assertEqual(before,c)
        with self.assertRaises(Hold):
            adoption.verify_inventory(p.base,p.images,c,n)
        for alter in (lambda x:x["origin"]["Mounts"][-1].update(RW=True),
                      lambda x:x["origin"]["Mounts"][-1].update(Source="/run/docker.sock"),
                      lambda x:x["origin"]["Mounts"][-1].update(Propagation="shared"),
                      lambda x:x["origin"]["HostConfig"]["Mounts"][-1]["BindOptions"].update(CreateMountpoint=True),
                      lambda x:x["origin"]["HostConfig"]["Mounts"][-1].update(ReadOnly=False),
                      lambda x:x["origin"]["Config"]["Env"].append("CHEZHI_CLOUD_OPS_NODE_ID="+"f"*32),
                      lambda x:x["origin"]["Config"]["Env"].append("CHEZHI_DATABASE_URL=foreign"),
                      lambda x:x["origin"]["HostConfig"].update(GroupAdd=["999"]),
                      lambda x:x["admin-gateway"]["HostConfig"].update(Privileged=True)):
            changed=copy.deepcopy(before)
            alter(changed)
            with self.assertRaises(Hold):
                m.verify_inventory(p,changed,n)
        print("U3_MONITORED_INVENTORY_EXACT_EXTRA_MOUNTS_LEGACY_REJECTS PASS")

    def test_release_storage_signed_mount_and_mode_binding(self):
        self.data["release_storage"]="drafts"
        self.sign()
        profile=self.verify()
        self.assertEqual(profile.overlays(),(m.OVERLAY,m.release_overlay("drafts")))
        self.assertEqual(profile.environment()[m.RELEASE_ENV],"drafts")
        fixture=inventory.PrivateAdoptionTests()
        fixture.setUp()
        containers,network=fixture.c,fixture.n
        for role,container in containers.items():
            container["Image"]=profile.images[role]
        origin=containers["origin"]
        pins=monitoring.expected_env(profile.data["node_id"],profile.base["deployment_id"],profile.manifest_sha256)
        pins[m.RELEASE_ENV]="drafts"
        origin["Config"]["Env"] += [k+"="+v for k,v in pins.items()]
        mounts={p:(p,True) for p in monitoring.DIRECTORIES}|m.release_mounts("drafts")
        for target,(source,ro) in mounts.items():
            origin["Mounts"].append(dict(Type="bind",Source=source,Destination=target,RW=not ro,Propagation="rprivate"))
        origin["HostConfig"]["Mounts"]=[dict(Type="bind",Source=x["Source"],Target=x["Destination"],ReadOnly=not x["RW"],
                                             BindOptions=dict(Propagation="rprivate")) for x in origin["Mounts"]]
        with patch.object(m,"verify_release_directories",return_value=True):
            self.assertEqual(m.verify_inventory(profile,containers,network)["lifecycle"],"running")
            for alter in (lambda c:c["Mounts"][-2].update(RW=True),
                          lambda c:c["Mounts"][-1].update(Source="/var/lib/other"),
                          lambda c:c["HostConfig"]["Mounts"][-1].update(ReadOnly=True),
                          lambda c:c["HostConfig"]["Mounts"][-1]["BindOptions"].update(CreateMountpoint=True),
                          lambda c:c["Config"]["Env"].remove(m.RELEASE_ENV+"=drafts")):
                changed=copy.deepcopy(containers)
                alter(changed["origin"])
                with self.assertRaises(Hold):
                    m.verify_inventory(profile,changed,network)
        self.data["release_storage"]="write-anywhere"
        self.sign()
        with self.assertRaises(Hold):
            self.verify()
