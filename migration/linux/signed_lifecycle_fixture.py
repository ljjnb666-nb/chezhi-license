"""Hosted-only integration of signed approvals with the cloud lifecycle adapter.

Uses the existing synthetic project and reviewed test-only image identities.
The production manifest/release trust verification is deliberately not claimed:
local fixture images have tags rather than published immutable registry digests.
No production keys, endpoint, or host are used.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

import cloud_lifecycle_adapter as cloud
import compose_lifecycle_fixture as base
import deployment_txn as txn
import operation_authorization as auth
import runtime_adoption as adoption
from compose_plan import Hold, require


class HostedAdapter(cloud.CloudLifecycle):
    def __init__(self,fixture,binding,operation,expected):
        require(base.fixture_scope(fixture.root,os.environ)==fixture.project,"signed_fixture_scope")
        self.fixture=fixture
        self.binding=binding
        self.operation=operation
        self.ids=dict(fixture.ids)
        self.db_digest=fixture.trusted_db_digest
        self.system_id=fixture.system_id
        self.expected=dict(expected)
        self.command=lambda args: fixture.run(args,timeout=55 if args[0] in ("start","stop") else 30,
                                              allow_failure=True)
        self.fence_check=self.fence
        self.trust_check=lambda permit: all(permit[k]==self.expected[k] for k in auth.CONTEXT)
        self.lineage_check=self.lineage
        self.gateway_check=lambda ids: (ids==fixture.ids and fixture.gateway_status(False)=="404"
                                       and fixture.gateway_status(True)=="403")
        self.effects=[]

    def inventory(self):
        f=self.fixture
        states=f.inventory()
        containers={role:json.loads(f.run(["container","inspect","--format","{{json .}}",cid]))
                    for role,cid in self.ids.items()}
        network=json.loads(f.run(["network","inspect","--format","{{json .}}",f.project+"_private"]))
        paths={"origin":str(f.root/"runtime"),"license-gateway":str(f.root/"gateway"),
               "admin-gateway":str(f.root/"admin")}
        result=adoption.verify_inventory(f.project,f.env["CHEZHI_PG_VOLUME"],paths,
                    {"license":"license.fixture.invalid","admin":"admin.fixture.invalid"},
                    f.image_ids,containers,network,allow_partial=True)
        require(result["container_ids"]==self.ids and result["states"]==states,
                "signed_fixture_inventory_changed")
        return states

    def fence(self):
        # The hosted fixture has an internal network and no connector.
        # This is not an assertion about production ingress or other hosts.
        return base.fixture_scope(self.fixture.root,os.environ)==self.fixture.project

    def verify_release(self):
        f=self.fixture
        for role,ref in f.images.items():
            require(f.run(["image","inspect","--format","{{.Id}}",ref])==f.image_ids[role],
                    "signed_fixture_image_changed")

    def db_offline(self):
        require(self.fixture.offline_identity()==self.system_id,"signed_fixture_offline_identity")
        return True

    def lineage(self,record):
        # The authorization bridge holds the original controller lock.
        with txn.open_directory(str(self.fixture.root/"controller")) as directory:
            journal=txn.Journal(directory)
            require(journal.read()==record,"signed_fixture_record_changed")
            base.verify_install_lineage(self.fixture,journal,recovering=record["phase"]!="committed")
        return True

    def receipt(self,step):
        # Preserve this hosted deployment's existing receipt format so the
        # earlier install and subsequent paired-backup fixture can verify it.
        return base.digest([self.binding,step,self.ids,self.system_id])

    def apply(self,step,binding):
        super().apply(step,binding)
        self.effects.append(step)


def ssl(*args):
    subprocess.run(["/usr/bin/openssl",*args],check=True,stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)


def exercise(fixture,previous):
    require(base.fixture_scope(fixture.root,os.environ)==fixture.project,"signed_fixture_scope")
    directory=str(fixture.root/"controller")
    with tempfile.TemporaryDirectory(prefix="signed-lifecycle-",dir=fixture.root) as name:
        root=Path(name)
        key=root/"key.pem"
        public=root/"public.der"
        ssl("genpkey","-algorithm","ED25519","-out",str(key))
        ssl("pkey","-in",str(key),"-pubout","-outform","DER","-out",str(public))
        pub=public.read_bytes()
        pin=auth.trust.sha(pub)
        for operation in ("stop","start"):
            binding=(secrets.token_hex(16),fixture.deployment_id,fixture.manifest)
            expected=dict(host_sha256=base.digest([fixture.project,str(fixture.root)]),
                          release_sha256=base.digest(fixture.image_ids),
                          database_sha256=fixture.trusted_db_digest,manifest_sha256=binding[2],
                          deployment_id=binding[1],transaction_id=binding[0],
                          previous_transaction_id=previous,operation=operation)
            adapter=HostedAdapter(fixture,binding,operation,expected)
            def sign():
                now=int(time.time())
                raw=json.dumps(dict(schema=auth.SCHEMA,**expected,issued_at=now-1,expires_at=now+899),
                               sort_keys=True,separators=(",",":")).encode()
                src,sig=root/"permit",root/"signature"
                src.write_bytes(raw)
                ssl("pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(src),"-out",str(sig))
                return raw,sig.read_bytes()
            raw,sig=sign()
            def execute(approval,signature,apply,resume=False):
                return auth.execute(directory,approval,signature,pub,pin,expected,
                            check_context=adapter.check_context,apply=apply,
                            observe=adapter.observe,resume=resume)
            try:
                execute(raw+b" ",sig,adapter.apply)
            except Hold:
                require(not adapter.effects,"signed_fixture_invalid_signature_effect")
            else:
                raise Hold("signed_fixture_invalid_signature_accepted")
            if operation=="stop":
                def lost_ack(step,context):
                    adapter.apply(step,context)
                    if step=="stop_database":
                        raise InterruptedError("hosted lost acknowledgement")
                try:
                    execute(raw,sig,lost_ack)
                except InterruptedError:
                    require(fixture.all_stopped(base.SERVICES) and
                            txn.status(directory)["state"]=="pending","signed_fixture_pending_missing")
                else:
                    raise Hold("signed_fixture_interrupt_missing")
                raw,sig=sign()
                adapter=HostedAdapter(fixture,binding,operation,expected)
                result=execute(raw,sig,adapter.apply,resume=True)
                require(adapter.effects==["verify_stopped"],"signed_fixture_pending_replayed")
                print("compose_signed_cloud_adapter_offline_reconciliation PASS",flush=True)
            else:
                result=execute(raw,sig,adapter.apply)
            require(result["phase"]=="committed" and fixture.inventory()==cloud.boundary(
                    operation,len(txn.PLANS[operation])),"signed_fixture_operation_incomplete")
            before=list(adapter.effects)
            raw,sig=sign()
            require(execute(raw,sig,adapter.apply)==result and adapter.effects==before,
                    "signed_fixture_committed_replayed")
            previous=binding[0]
            print("compose_signed_cloud_adapter_"+operation+" PASS",flush=True)
    require(fixture.database_identity()==fixture.system_id,"signed_fixture_database_changed")
