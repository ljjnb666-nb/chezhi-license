import copy
import json
import unittest

import monitored_manifest as m
import monitored_upgrade as u
import cloud_monitoring_contract as monitoring
import deployment_txn as txn
import release_trust as trust
import private_runtime_adoption as adoption
from compose_plan import Hold
import test_monitored_manifest as fixtures
import test_private_runtime_adoption as inventory

class MonitoredUpgradeTests(unittest.TestCase):
    def setUp(self):
        f=fixtures.MonitoredManifestTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.old=self.review()
        self.old_profile=m.verify(**self.old)
        self.old_data=copy.deepcopy(f.data)
        self.old_release=copy.deepcopy(f.f.data)

    def review(self):
        f=self.f
        key,pub=f.pub.read_bytes(),f.f.pub.read_bytes()
        return dict(raw=f.raw,signature=f.sig,key=key,review_pin=trust.sha(key),
                    expected_digest=trust.sha(f.raw),expected_host="c"*64,expected_release=trust.sha(f.f.raw),
                    release_raw=f.f.raw,release_signature=f.f.signature,publisher_key=pub,publisher_pin=trust.sha(pub),
                    commit=f.f.data["source_commit"],minimum_sequence=5,root=f.f.bundle,
                    operator_pin="d"*64,custody_pin="e"*64)
    def target(self,roles=("origin",),change=None):
        f=self.f
        f.data=copy.deepcopy(self.old_data)
        f.f.data=copy.deepcopy(self.old_release)
        f.f.data.update(sequence=6,source_commit="b"*40)
        for i,r in enumerate(roles):
            ref="new-"+r.replace("_","-")+"@sha256:"+str(i+1)*64
            f.f.data["images"][r]=dict(reference=ref,image_id="sha256:"+format(i+1,"x")*64)
            f.data["base_manifest"]["images"][r]=ref
        f.data.update(scope=m.UPGRADE_SCOPE,previous_manifest_sha256=self.old_profile.manifest_sha256)
        if change:
            change(f.data,f.f.data)
        f.f.sign()
        f.data["release_sha256"]=trust.sha(f.f.raw)
        f.sign()
        return self.review()

    def test_signed_target_transition_and_fresh_install_denial(self):
        target=self.target()
        old,new,t,changed=u.transition(self.old,target,"f"*64)
        self.assertEqual(changed,("origin",))
        self.assertEqual(t["new_manifest_sha256"],new.manifest_sha256)
        self.assertNotEqual(old.environment()["CHEZHI_CLOUD_OPS_MANIFEST_SHA256"],
                            new.environment()["CHEZHI_CLOUD_OPS_MANIFEST_SHA256"])
        with self.assertRaises(Hold):
            m.install_context(new,dict(host_sha256="c"*64,release_sha256=t["new_release_sha256"],
                database_sha256="f"*64,manifest_sha256=new.manifest_sha256,deployment_id=new.base["deployment_id"],
                transaction_id="a"*32,previous_transaction_id=None,operation="install_preprovisioned"))
        for args in (
            (("license_gateway",),None),
            (("origin",),lambda m,r:m.update(node_id="a"*32)),
            (("origin",),lambda m,r:m.update(previous_manifest_sha256="a"*64)),
            (("origin",),lambda m,r:r.update(sequence=5)),
            (("origin","postgres"),None),
            (("origin",),lambda m,r:m.update(scope="fresh_install_only")),
        ):
            with self.assertRaises(Hold):
                u.transition(self.old,self.target(*args),"f"*64)
        with self.assertRaises(Hold):
            u.transition(self.old,dict(target,operator_pin="a"*64),"f"*64)
        with self.assertRaises(Hold):
            u.transition(self.old,target,"0"*64)
        print("U3_MONITORED_UPGRADE_SIGNED_TARGET_ORIGIN_AND_LINEAGE_GATE PASS")

    def test_target_inventory_identity_and_pin_proposal(self):
        old,new,t,changed=u.transition(self.old,self.target(),"f"*64)
        fixture=inventory.PrivateAdoptionTests()
        fixture.setUp()
        c,n=fixture.c,fixture.n
        ids={r:item["Id"] for r,item in c.items()}
        for r,item in c.items():
            item["Image"]=new.images[r]
            item["State"].update(Status="exited",Running=False)
        n["Containers"]={}
        origin=c["origin"]
        origin["Id"]="9"*64
        origin["State"].update(Status="created",Running=False,StartedAt="0001-01-01T00:00:00Z")
        pins=monitoring.expected_env(new.data["node_id"],new.base["deployment_id"],new.manifest_sha256)
        origin["Config"]["Env"] += [k+"="+x for k,x in pins.items()]
        for path in monitoring.DIRECTORIES:
            origin["Mounts"].append(dict(Type="bind",Source=path,Destination=path,RW=False,Propagation="rprivate"))
        origin["HostConfig"]["Mounts"]=[dict(Type="bind",Source=x["Source"],Target=x["Destination"],ReadOnly=True,
            BindOptions=dict(Propagation="rprivate")) for x in origin["Mounts"]]
        report=m.verify_inventory(new,c,n,allow_partial=True,allow_upgrade_created=True)
        self.assertEqual(report["states"]["origin"],"created")
        # Never accept a previously started process masquerading as a
        # newly created replacement, even inside the upgrade observation.
        origin["State"]["StartedAt"]="2026-01-01T00:00:00Z"
        with self.assertRaises(Hold):
            m.verify_inventory(new,c,n,allow_partial=True,allow_upgrade_created=True)
        origin["State"]["StartedAt"]="0001-01-01T00:00:00Z"
        with self.assertRaises(Hold):
            m.verify_inventory(new,c,n,allow_partial=True)
        with self.assertRaises(Hold):
            m.verify_inventory(old,c,n,allow_partial=True,allow_upgrade_created=True)
        for r,item in c.items():
            item["State"].update(Status="running",Running=True)
        n["Containers"]={ids["postgres"]:{}}
        report=m.verify_inventory(new,c,n)
        record=dict(schema=txn.SCHEMA,transaction_id="c"*32,deployment_id=new.base["deployment_id"],
            manifest_sha256=old.manifest_sha256,operation="upgrade",phase="committed",
            previous_transaction_id="b"*32,upgrade_transition=t,
            receipts=[dict(step=s,evidence_sha256="f"*64) for s in txn.PLANS["upgrade"]])
        proposal=u.pin_candidate(old,new,ids,report,record)
        self.assertEqual(proposal["runtime"]["ids"]["origin"],"9"*64)
        self.assertTrue(proposal["activation_required"])
        self.assertFalse(proposal["publication_authorized"])
        with self.assertRaises(Hold):
            u.pin_candidate(old,new,ids,dict(report,container_ids=ids),record)
        wrong=copy.deepcopy(c)
        wrong["origin"]["Config"]["Env"]=[x if not x.startswith("CHEZHI_CLOUD_OPS_MANIFEST_SHA256=") else
            "CHEZHI_CLOUD_OPS_MANIFEST_SHA256="+old.manifest_sha256 for x in origin["Config"]["Env"]]
        with self.assertRaises(Hold):
            m.verify_inventory(new,wrong,n)
        print("U3_MONITORED_UPGRADE_TARGET_CREATED_AND_OLD_PIN_DENIAL PASS")
