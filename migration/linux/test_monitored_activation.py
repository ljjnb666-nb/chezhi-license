"""Real Ed25519 and durable journal; synthetic inventory/backup evidence."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import monitored_activation as a
import monitored_manifest as m
import monitored_upgrade as u
import monitored_operation as op
import private_activation as proof
import private_install as install
import private_upgrade_driver as driver
import operation_authorization as auth
import deployment_txn as txn
import cloud_monitoring_contract as monitoring
import test_monitored_upgrade as fixtures
import test_private_runtime_adoption as inventory
from compose_plan import Hold

class MonitoredActivationTests(unittest.TestCase):
    def setUp(self):
        f=fixtures.MonitoredUpgradeTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        signer=f.f.f
        self.keyfile=signer.root/"operator.pem"
        pub=signer.root/"operator.der"
        signer.run_ssl("genpkey","-algorithm","ED25519","-out",str(self.keyfile))
        signer.run_ssl("pkey","-in",str(self.keyfile),"-pubout","-outform","DER","-out",str(pub))
        self.key=pub.read_bytes()
        self.old_review=dict(f.old,operator_pin=m.trust.sha(self.key))
        self.new_review=dict(f.target(),operator_pin=m.trust.sha(self.key))
        self.old,self.new,self.t,_=u.transition(self.old_review,self.new_review,"f"*64)
        self.dep=self.old.base["deployment_id"]
        self.anchor="1"*32
        self.uid="2"*32
        self.aid="3"*32
        self.db="d"*64
        self.system="7561234567890123456"
        self.report="e"*64
        inv=inventory.PrivateAdoptionTests()
        inv.setUp()
        self.c,self.n=inv.c,inv.n
        self.old_ids={r:x["Id"] for r,x in self.c.items()}
        for role,item in self.c.items():
            item["Image"]=self.new.images[role]
        origin=self.c["origin"]
        origin["Id"]="9"*64
        self.ids={r:x["Id"] for r,x in self.c.items()}
        pins=monitoring.expected_env(self.new.data["node_id"],self.dep,self.new.manifest_sha256)
        origin["Config"]["Env"] += [k+"="+v for k,v in pins.items()]
        for path in monitoring.DIRECTORIES:
            origin["Mounts"].append(dict(Type="bind",Source=path,Destination=path,RW=False,Propagation="rprivate"))
        origin["HostConfig"]["Mounts"]=[dict(Type="bind",Source=x["Source"],Target=x["Destination"],
            ReadOnly=True,BindOptions=dict(Propagation="rprivate")) for x in origin["Mounts"]]
        self.install_ctx=dict(host_sha256="c"*64,release_sha256=self.t["old_release_sha256"],
            database_sha256=self.db,manifest_sha256=self.old.manifest_sha256,deployment_id=self.dep,
            transaction_id=self.anchor,previous_transaction_id=None,operation="install_preprovisioned")
        self.expected=dict(host_sha256="c"*64,database_sha256=self.db,system_identifier=self.system,
            deployment_id=self.dep,transaction_id=self.uid,previous_transaction_id=self.anchor,
            old_manifest_sha256=self.old.manifest_sha256,old_ids=self.old_ids,transition=self.t)
        self.install_permit=self.sign(dict(schema=auth.SCHEMA,**self.install_ctx,issued_at=100,expires_at=200),self.keyfile)
        self.upgrade_permit=self.sign(dict(schema=driver.SCHEMA,**self.expected,issued_at=201,expires_at=300),self.keyfile)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=tmp.name
        with txn.locked(self.path) as j:
            b=(self.anchor,self.dep,self.old.manifest_sha256)
            j.begin(*b,"install_preprovisioned")
            for i,step in enumerate(install.STEPS):
                digest=install.receipt(b,step,{r:self.old_ids[r] for r in install.boundary(i+1)},
                        self.old.images,self.db,self.t["old_release_sha256"])
                j.advance(*b,lambda *_:None,lambda *_:digest)
            b=(self.uid,self.dep,self.old.manifest_sha256)
            j.begin_upgrade(self.anchor,*b,self.t)
            pair="a"*64
            for i,step in enumerate(driver.STEPS):
                if i==driver.PAIR:
                    digest=pair
                elif i==driver.SWITCH:
                    digest=txn.record_digest([b,step,self.new.manifest_sha256,self.old_ids,self.ids,self.system,pair])
                else:
                    digest=txn.record_digest(["chezhi.private.upgrade.v2",b,step,
                        self.old_ids if i<driver.SWITCH else self.ids,self.db,self.system,self.t])
                j.advance(*b,lambda *_:None,lambda *_:digest)
            self.record=j.read()
        self.data=dict(schema=proof.SCHEMA,host_sha256="c"*64,deployment_id=self.dep,
            activation_id=self.aid,upgrade_id=self.uid,upgrade_record_sha256=txn.record_digest(self.record),
            database_sha256=self.db,system_identifier=self.system,old_ids=self.old_ids,new_ids=self.ids,
            old_images=self.old.images,new_images=self.new.images,transition=self.t,review_report_sha256=self.report)
        self.raw,self.sig=self.sign(self.data,self.f.f.review)
    def sign(self,data,key):
        signer=self.f.f.f
        raw=json.dumps(data,separators=(",",":")).encode()
        path=signer.root/"activation-test-input"
        sig=signer.root/"activation-test-signature"
        path.write_bytes(raw)
        signer.run_ssl("pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(path),"-out",str(sig))
        return raw,sig.read_bytes()
    def activate(self,**kw):
        args=dict(raw=self.raw,sig=self.sig,old_review=self.old_review,new_review=self.new_review,
            compatibility_sha256="f"*64,expected=self.expected,activation_id=self.aid,anchor=self.anchor,
            install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,operator_key=self.key,
            ids=self.ids,review_report_sha256=self.report,observe_inventory=lambda:(self.c,self.n),
            live_check=lambda data,pins: data==self.data and pins["activation_required"]
                and not pins["publication_authorized"],directory_check=lambda:True)
        return a.activate(self.path,**(args|kw))
    def test_activation_replay_and_denials(self):
        for bad in (dict(sig=b"\0"*64),dict(install_permit=(self.install_permit[0],b"\0"*64)),
                    dict(upgrade_permit=(self.upgrade_permit[0],b"\0"*64)),
                    dict(review_report_sha256="b"*64),dict(live_check=lambda *_:False),
                    dict(ids=self.old_ids),dict(anchor="4"*32)):
            with self.assertRaises(Hold):
                self.activate(**bad)
            with txn.locked(self.path) as j:
                self.assertEqual(j.read(),self.record)
                self.assertIsNone(txn.archive_record(j.directory,self.uid))
        activated=self.activate()
        self.assertEqual(activated["manifest_sha256"],self.new.manifest_sha256)
        self.assertEqual(self.activate(),activated)
        with txn.locked(self.path) as j:
            self.assertEqual(txn.release_floor(j.directory,j.read()),(6,self.t["new_release_sha256"]))
            self.assertEqual(txn.archive_record(j.directory,self.uid),self.record)
        print("U3_MONITORED_ACTIVATION_SIGNED_INSTALL_UPGRADE_HISTORY_AND_REPLAY PASS")
    def test_pin_read_gate_rejects_mixed_generation(self):
        old=dict(deployment_id=self.dep,manifest_sha256=self.old.manifest_sha256)
        new=dict(deployment_id=self.dep,manifest_sha256=self.new.manifest_sha256)
        runtime=dict(new,ids=self.ids,images=self.new.images)
        with patch.object(a.controller.resources,"node_id",return_value=self.new.data["node_id"]), \
             patch.object(a.controller,"binding",return_value=new), \
             patch.object(a.runtime,"read_pin",return_value=runtime):
            self.assertTrue(a.verify_publisher_pins(self.new,self.ids,node_file="node",
                controller_file="controller",runtime_file="runtime"))
            for c,r in ((old,runtime),(new,dict(runtime,**old)),(new,dict(runtime,ids=self.old_ids))):
                with patch.object(a.controller,"binding",return_value=c), \
                     patch.object(a.runtime,"read_pin",return_value=r),self.assertRaises(Hold):
                    a.verify_publisher_pins(self.new,self.ids,node_file="node",
                        controller_file="controller",runtime_file="runtime")
        print("U3_MONITORED_ACTIVATION_MIXED_PUBLISHER_PIN_DENIAL PASS")

    def test_runtime_first_handoff_prefixes(self):
        old=dict(deployment_id=self.dep,manifest_sha256=self.old.manifest_sha256)
        new=dict(deployment_id=self.dep,manifest_sha256=self.new.manifest_sha256)
        old_r=dict(old,ids=self.old_ids,images=self.old.images)
        new_r=dict(new,ids=self.ids,images=self.new.images)
        def observe():
            return a.observe_handoff(self.old,self.new,self.old_ids,self.ids,
                node_file="node",controller_file="controller",runtime_file="runtime")
        with patch.object(a.controller.resources,"node_id",return_value=self.old.data["node_id"]):
            for c,r,state in ((old,old_r,"old"),(old,new_r,"runtime_replaced"),(new,new_r,"new")):
                with patch.object(a.controller,"binding",return_value=c), \
                     patch.object(a.runtime,"read_pin",return_value=r):
                    self.assertEqual(observe(),state)
            for c,r in ((new,old_r),(new,dict(new_r,ids=self.old_ids)),
                        (old,dict(new_r,images=self.old.images))):
                with patch.object(a.controller,"binding",return_value=c), \
                     patch.object(a.runtime,"read_pin",return_value=r),self.assertRaises(Hold):
                    observe()
            with patch.object(a.controller,"binding",return_value=old), \
                 patch.object(a.runtime,"read_pin",side_effect=[old_r,new_r]),self.assertRaises(Hold):
                observe()
        with patch.object(a.controller.resources,"node_id",return_value="wrong"),self.assertRaises(Hold):
            observe()
        print("U3_MONITORED_HANDOFF_PREFIX_AND_CHANGED_READ_DENIAL PASS")


    def test_root_pin_persistence_and_uncertain_directory_sync(self):
        # Real file operations and fault injection. On an unprivileged CI
        # runner only root custody checks are simulated, never a production claim.
        import os
        import stat
        from types import SimpleNamespace
        from contextlib import ExitStack
        name=a._PIN_NAMES[1]
        old=dict(deployment_id=self.dep,manifest_sha256=self.old.manifest_sha256)
        new=dict(deployment_id=self.dep,manifest_sha256=self.new.manifest_sha256)
        real_stat=os.fstat
        real_sync=os.fsync
        root=os.geteuid()==0 and os.getegid()==0
        def metadata(fd):
            s=real_stat(fd)
            if root:
                return s
            return SimpleNamespace(**{k:getattr(s,k) for k in
                ("st_mode","st_nlink","st_size","st_ino","st_dev","st_mtime_ns","st_ctime_ns")},
                st_uid=0,st_gid=0)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/name
            path.write_text(json.dumps(old),encoding="ascii")
            path.chmod(0o400)
            directory=os.open(tmp,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with ExitStack() as stack:
                    if not root:
                        stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                        stack.enter_context(patch.object(a.os,"getegid",return_value=0))
                        stack.enter_context(patch.object(a.os,"fstat",side_effect=metadata))
                        stack.enter_context(patch.object(a.os,"fchown"))
                    def replace():
                        a._replace_root_pin(directory,name,old,new)
                    def fail_directory(fd):
                        if fd==directory:
                            raise OSError("injected directory fsync failure")
                        return real_sync(fd)
                    with patch.object(a.os,"fsync",side_effect=fail_directory),self.assertRaises(OSError):
                        replace()
                    self.assertEqual(json.loads(path.read_text()),new)
                    replace()
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o400)
                    self.assertEqual(list(Path(tmp).iterdir()),[path])
                    path.chmod(0o600)
                    with self.assertRaises(Hold):
                        replace()
                    path.chmod(0o400)
                    path.unlink()
                    with self.assertRaises(FileNotFoundError):
                        replace()
                    path.symlink_to(Path(tmp)/"missing")
                    with self.assertRaises(OSError):
                        replace()
                    self.assertTrue(path.is_symlink())
            finally:
                os.close(directory)
        print("U3_MONITORED_PIN_ATOMIC_REPLACE_AND_FSYNC_REPLAY PASS")


    def test_signed_handoff_resume_and_fail_closed(self):
        activated=self.activate()
        context,before,after=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        permit=self.sign(dict(schema=a.HANDOFF_SCHEMA,**context,issued_at=400,expires_at=500),self.keyfile)
        state={a._PIN_NAMES[0]:before["runtime"],a._PIN_NAMES[1]:before["controller"]}
        writes=[]
        isolated=[True]
        absent=[True]
        interrupted=[True]
        def write(directory,name,previous,target):
            self.assertIn(state[name],(previous,target))
            writes.append(name)
            state[name]=target
            if name==a._PIN_NAMES[0] and interrupted[0]:
                raise OSError("injected after visible runtime replacement")
        def handoff(**kw):
            args=dict(raw=self.raw,sig=self.sig,old_review=self.old_review,new_review=self.new_review,
                compatibility_sha256="f"*64,expected=self.expected,activation_id=self.aid,
                anchor=self.anchor,install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,
                operator_key=self.key,ids=self.ids,review_report_sha256=self.report,
                handoff_permit=permit,directory=123,node_file="node",
                observe_inventory=lambda:(self.c,self.n),directory_check=lambda:True,
                live_check=lambda data,pins:data==self.data and not pins["publication_authorized"],
                isolation_check=lambda:isolated[0],snapshots_absent=lambda:absent[0],clock=lambda:450)
            return a.handoff(self.path,**(args|kw))
        with patch.object(a.controller.resources,"node_id",return_value=self.new.data["node_id"]), \
             patch.object(a,"_read_root_pin_at",side_effect=lambda _,name:copy.deepcopy(state[name])), \
             patch.object(a,"_replace_root_pin",side_effect=write):
            for bad in (dict(clock=lambda:500),dict(handoff_permit=(permit[0],b"\0"*64)),
                        dict(isolation_check=lambda:False),dict(snapshots_absent=lambda:False)):
                with self.assertRaises(Hold):
                    handoff(**bad)
            self.assertEqual(writes,[])
            with self.assertRaises(OSError):
                handoff()
            self.assertEqual(state[a._PIN_NAMES[0]],after["runtime"])
            self.assertEqual(state[a._PIN_NAMES[1]],before["controller"])
            interrupted[0]=False
            isolated[0]=False
            with self.assertRaises(Hold):
                handoff()
            self.assertEqual(writes,[a._PIN_NAMES[0]])
            isolated[0]=True
            result=handoff()
            self.assertTrue(result["pins_durable"])
            self.assertFalse(result["publication_authorized"])
            self.assertEqual(state[a._PIN_NAMES[1]],after["controller"])
            self.assertEqual(handoff(),result)
            state[a._PIN_NAMES[0]]=before["runtime"]
            count=len(writes)
            with self.assertRaises(Hold):
                handoff()
            self.assertEqual(len(writes),count)
        print("U3_MONITORED_SIGNED_HANDOFF_RESUME_AND_DENIAL PASS")


    def test_persistent_systemd_isolation_requires_all_four_units(self):
        def show(unit):
            return ("Id="+unit+"\nLoadState=masked\nUnitFileState=masked\n"
                    "ActiveState=inactive\nSubState=dead\nNeedDaemonReload=no\nJob=\n")
        with patch.object(a.os,"geteuid",return_value=0), \
             patch.object(a,"_persistent_masks",return_value=((1,2,3),)*4), \
             patch.object(a,"_systemd_show",side_effect=show) as reader:
            self.assertTrue(a.verify_systemd_isolation())
            self.assertEqual([c.args[0] for c in reader.call_args_list],list(a.PUBLISH_UNITS)*2)
            for old,new in (("UnitFileState=masked","UnitFileState=masked-runtime"),
                            ("ActiveState=inactive","ActiveState=active"),
                            ("NeedDaemonReload=no","NeedDaemonReload=yes"),
                            ("Job=\n","Job=8\n"),("SubState=dead","SubState=running")):
                with patch.object(a,"_systemd_show",side_effect=lambda unit:show(unit).replace(old,new)), \
                     self.assertRaises(Hold):
                    a.verify_systemd_isolation()
            with patch.object(a,"_persistent_masks",side_effect=[((1,2,3),)*4,((1,2,4),)*4]), \
                 self.assertRaises(Hold):
                a.verify_systemd_isolation()
        print("U3_MONITORED_PERSISTENT_SYSTEMD_MASK_AND_DRAIN_DENIAL PASS")

    def test_old_snapshot_cleanup_real_files_and_fail_closed(self):
        import os
        from types import SimpleNamespace
        from contextlib import ExitStack
        identity=dict(node_id=self.old.data["node_id"],deployment_id=self.dep,
                      manifest_sha256=self.old.manifest_sha256)
        real_stat=os.fstat
        real_sync=os.fsync
        def metadata(fd):
            s=real_stat(fd)
            # Fixture uses real files but simulates root/reader-group ownership.
            return SimpleNamespace(**{k:getattr(s,k) for k in
                ("st_mode","st_nlink","st_size","st_ino","st_dev","st_mtime_ns","st_ctime_ns")},
                st_uid=0,st_gid=a.controller.resources.READER_GROUP)
        with tempfile.TemporaryDirectory() as tmp:
            dirs=[Path(tmp)/role for role in ("controller","runtime")]
            for p in dirs:
                p.mkdir(mode=0o750)
                p.chmod(0o750)
            names=[a.controller.NAME,a.runtime.NAME]
            schemas=[a.controller.SCHEMA,a.runtime.SCHEMA]
            specs=tuple((str(p),n,s) for p,n,s in zip(dirs,names,schemas))
            paths=[p/n for p,n in zip(dirs,names)]
            def populate():
                for p,schema in zip(paths,schemas):
                    p.write_text(json.dumps(dict(schema=schema,**identity)))
                    p.chmod(0o640)
            populate()
            with ExitStack() as stack:
                stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                stack.enter_context(patch.object(a.os,"getegid",return_value=0))
                stack.enter_context(patch.object(a.os,"fstat",side_effect=metadata))
                stack.enter_context(patch.object(a,"_snapshot_specs",return_value=specs))
                def cleanup(**kw):
                    return a._clear_old_snapshots(self.old,**(dict(authorize=lambda:True,
                        isolated=lambda:True)|kw))
                with self.assertRaises(Hold):
                    cleanup(authorize=lambda:False)
                self.assertTrue(all(p.exists() for p in paths))
                paths[1].write_text(json.dumps(dict(schema=schemas[1],**(identity|{
                    "manifest_sha256":self.new.manifest_sha256}))))
                with self.assertRaises(Hold):
                    cleanup()
                self.assertTrue(all(p.exists() for p in paths))
                populate()
                def fail_sync(fd):
                    if not paths[0].exists() and paths[1].exists():
                        raise OSError("injected directory fsync interruption")
                    return real_sync(fd)
                with patch.object(a.os,"fsync",side_effect=fail_sync),self.assertRaises(OSError):
                    cleanup()
                self.assertFalse(paths[0].exists())
                self.assertTrue(paths[1].exists())
                self.assertTrue(cleanup())
                self.assertTrue(a.snapshots_absent())
                self.assertTrue(cleanup())
                paths[0].symlink_to(paths[1])
                self.assertFalse(a.snapshots_absent())
                with self.assertRaises(OSError):
                    cleanup()
                self.assertTrue(paths[0].is_symlink())
        print("U3_MONITORED_OLD_SNAPSHOT_CLEANUP_AND_FSYNC_REPLAY PASS")

    def test_cleanup_scoped_handoff_revalidates_and_resumes(self):
        activated=self.activate()
        ctx,before,after=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        def permit(schema):
            return self.sign(dict(schema=schema,**ctx,issued_at=400,expires_at=500),self.keyfile)
        approved=permit(a.CLEANUP_HANDOFF_SCHEMA)
        narrow=permit(a.HANDOFF_SCHEMA)
        state={a._PIN_NAMES[0]:before["runtime"],a._PIN_NAMES[1]:before["controller"]}
        present=[True,True]
        effects=[]
        interrupt=[True]
        def cleanup(profile,*,authorize,isolated):
            self.assertEqual(profile,self.old)
            for i in range(2):
                self.assertTrue(authorize())
                self.assertTrue(isolated())
                if present[i]:
                    present[i]=False
                    effects.append("clear"+str(i))
                    if interrupt[0]:
                        raise OSError("injected cleanup interruption")
            return True
        def write(_,name,previous,target):
            self.assertFalse(any(present))
            effects.append(name)
            state[name]=target
        def run(**kw):
            args=dict(raw=self.raw,sig=self.sig,old_review=self.old_review,new_review=self.new_review,
                compatibility_sha256="f"*64,expected=self.expected,activation_id=self.aid,
                anchor=self.anchor,install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,
                operator_key=self.key,ids=self.ids,review_report_sha256=self.report,
                handoff_permit=approved,directory=123,node_file="node",cleanup_old=True,
                observe_inventory=lambda:(self.c,self.n),directory_check=lambda:True,
                live_check=lambda data,pins:data==self.data and not pins["publication_authorized"],
                isolation_check=lambda:True,snapshots_absent=lambda:not any(present),clock=lambda:450)
            return a.handoff(self.path,**(args|kw))
        with patch.object(a.controller.resources,"node_id",return_value=self.new.data["node_id"]), \
             patch.object(a,"_read_root_pin_at",side_effect=lambda _,name:copy.deepcopy(state[name])), \
             patch.object(a,"_replace_root_pin",side_effect=write), \
             patch.object(a,"_clear_old_snapshots",side_effect=cleanup):
            for bad in (dict(handoff_permit=narrow),dict(clock=lambda:500),
                        dict(isolation_check=lambda:False),dict(cleanup_old=False)):
                with self.assertRaises(Hold):
                    run(**bad)
            self.assertEqual(effects,[])
            with self.assertRaises(OSError):
                run()
            self.assertEqual(effects,["clear0"])
            self.assertEqual(state[a._PIN_NAMES[0]],before["runtime"])
            interrupt[0]=False
            with self.assertRaises(Hold):
                run(clock=lambda:500)
            self.assertEqual(effects,["clear0"])
            result=run()
            self.assertEqual(effects,["clear0","clear1",*a._PIN_NAMES])
            self.assertTrue(result["pins_durable"])
            self.assertFalse(result["publication_authorized"])
            self.assertEqual(run(),result)
            present[0]=True
            count=len(effects)
            with self.assertRaises(Hold):
                run()
            self.assertEqual(len(effects),count)
        print("U3_MONITORED_CLEANUP_SCOPE_AND_HANDOFF_REPLAY PASS")

    def test_host_handoff_fixed_paths_and_fence(self):
        import os
        from contextlib import nullcontext
        kwargs=dict(old_review=self.old_review,new_review=self.new_review,
            compatibility_sha256="f"*64,expected=self.expected,activation_id=self.aid,
            anchor=self.anchor,install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,
            operator_key=self.key,ids=self.ids,review_report_sha256=self.report,
            handoff_permit=(b"x",b"y"),observe_inventory=lambda:(self.c,self.n),
            live_check=lambda *_:True,fence_check=lambda:True)
        with patch.object(a.os,"geteuid",return_value=0), \
             patch.object(a.os,"getegid",return_value=0), \
             patch.object(a,"verify_systemd_isolation",return_value=True), \
             patch.object(a,"_verify_publication_inhibitor_at",return_value=True), \
             patch.object(a.controller,"publication_fence",side_effect=lambda *args,**kw:nullcontext(lambda:True)), \
             patch.object(a,"_open_host_pin_directory",return_value=123) as opened, \
             patch.object(a.os,"close") as closed, \
             patch.object(a,"handoff",return_value={"publication_authorized":False}) as run:
            with self.assertRaises(Hold):
                a.handoff_host(self.raw,self.sig,**(kwargs|dict(fence_check=lambda:False)))
            opened.assert_not_called()
            self.assertFalse(a.handoff_host(self.raw,self.sig,**kwargs)["publication_authorized"])
            args,passed=run.call_args
            self.assertEqual(args[0],a.controller.STATE)
            self.assertEqual(passed["node_file"],a.controller.resources.NODE_FILE)
            self.assertEqual(passed["directory"],123)
            self.assertTrue(passed["cleanup_old"])
            self.assertIs(passed["snapshots_absent"],a.snapshots_absent)
            self.assertTrue(passed["isolation_check"]())
            closed.assert_called_once_with(123)
        print("U3_MONITORED_FIXED_HOST_ADAPTER_FENCE_GATE PASS")

    def test_publication_fence_real_flock_and_inode_replacement(self):
        import os
        from types import SimpleNamespace
        from contextlib import ExitStack
        real_fstat=os.fstat
        real_stat=os.stat
        def metadata(s):
            return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_gid=0,
                st_nlink=s.st_nlink,st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"cloud-publication.lock"
            path.touch(mode=0o400)
            path.chmod(0o400)
            # Real kernel locks; only ownership is simulated for non-root CI.
            with ExitStack() as stack:
                if os.geteuid()!=0 or os.getegid()!=0:
                    stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                    stack.enter_context(patch.object(a.os,"fstat",side_effect=lambda fd:metadata(real_fstat(fd))))
                    stack.enter_context(patch.object(a.os,"stat",side_effect=lambda *args,**kw:metadata(real_stat(*args,**kw))))
                fence=a.controller.publication_fence
                with fence(path) as first:
                    with fence(path) as second:
                        self.assertTrue(first() and second())
                        with self.assertRaises(Hold):
                            with fence(path,exclusive=True):
                                self.fail("exclusive lock admitted during publication")
                with self.assertRaises(Hold):
                    first()
                with fence(path,exclusive=True) as exclusive:
                    with self.assertRaises(Hold):
                        with fence(path):
                            self.fail("publisher admitted during handoff")
                    replacement=Path(tmp)/"replacement"
                    # Use raw open because os.stat is patched for the fixture.
                    fd=os.open(replacement,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400)
                    os.close(fd)
                    os.replace(replacement,path)
                    with self.assertRaises(Hold):
                        exclusive()
                with fence(path,exclusive=True) as reopened:
                    self.assertTrue(reopened())
            path.unlink()
            # Test identity denial independently from missing-file denial.
            with patch.object(a.os,"geteuid",return_value=65534),self.assertRaises(Hold):
                with a.controller.publication_fence(path):
                    self.fail("unprivileged fence admitted")
            with patch.object(a.os,"geteuid",return_value=0),self.assertRaises(FileNotFoundError):
                with a.controller.publication_fence(path):
                    self.fail("missing fence admitted")
        print("U3_MONITORED_PUBLICATION_REAL_FLOCK_AND_INODE_DENIAL PASS")

    def test_persistent_mask_prefix_and_provision_no_overwrite(self):
        import os
        from types import SimpleNamespace
        from contextlib import ExitStack
        real_fstat,real_stat=os.fstat,os.stat
        def root_metadata(s):
            return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_gid=0,
                st_nlink=s.st_nlink,st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino,
                st_ctime_ns=s.st_ctime_ns)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with ExitStack() as stack:
                    if os.geteuid()!=0 or os.getegid()!=0:
                        stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                        stack.enter_context(patch.object(a.os,"getegid",return_value=0))
                        stack.enter_context(patch.object(a.os,"fstat",side_effect=lambda fd:root_metadata(real_fstat(fd))))
                        stack.enter_context(patch.object(a.os,"stat",side_effect=lambda *args,**kw:root_metadata(real_stat(*args,**kw))))
                    yes=lambda:True
                    name=Path(a.controller.FENCE).name
                    with self.assertRaises(Hold):
                        a._provision_publication_fence_at(fd,authorize=lambda:False)
                    self.assertTrue(a._provision_publication_fence_at(fd,authorize=yes))
                    inode=real_stat(path/name).st_ino
                    self.assertTrue(a._provision_publication_fence_at(fd,authorize=yes))
                    self.assertEqual(real_stat(path/name).st_ino,inode)
                    bad=path/a.PUBLISH_UNITS[-1]
                    bad.write_text("existing unit")
                    with self.assertRaises(Hold):
                        a._persist_masks_at(fd,authorize=yes)
                    self.assertEqual(bad.read_text(),"existing unit")
                    self.assertEqual(set(os.listdir(fd)),{name,bad.name})
                    bad.unlink()
                    real_sync=os.fsync
                    def interrupt(directory):
                        raise OSError("injected mask fsync failure")
                    with patch.object(a.os,"fsync",side_effect=interrupt),self.assertRaises(OSError):
                        a._persist_masks_at(fd,authorize=yes)
                    first=[u for u in a.PUBLISH_UNITS if u in os.listdir(fd)]
                    self.assertEqual(len(first),1)
                    self.assertTrue(first[0].endswith(".timer"))
                    self.assertEqual(os.readlink(first[0],dir_fd=fd),"/dev/null")
                    before=real_stat(first[0],dir_fd=fd,follow_symlinks=False).st_ino
                    self.assertTrue(a._persist_masks_at(fd,authorize=yes))
                    self.assertEqual(real_stat(first[0],dir_fd=fd,follow_symlinks=False).st_ino,before)
                    self.assertTrue(all(os.readlink(u,dir_fd=fd)=="/dev/null" for u in a.PUBLISH_UNITS))
                    self.assertTrue(a._persist_masks_at(fd,authorize=yes))
            finally:
                os.close(fd)
        print("U3_MONITORED_PERSISTENT_MASK_PREFIX_AND_FENCE_PROVISION PASS")

    def test_isolation_scope_does_not_reuse_cleanup_permit(self):
        activated=self.activate()
        ctx,before,after=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        def permit(schema):
            return self.sign(dict(schema=schema,**ctx,issued_at=400,expires_at=500),self.keyfile)
        state={a._PIN_NAMES[0]:before["runtime"],a._PIN_NAMES[1]:before["controller"]}
        isolated=[False]
        effects=[]
        def establish(authorize):
            self.assertTrue(authorize())
            isolated[0]=True
            effects.append("isolate")
            return True
        def cleanup(*args,**kw):
            self.assertTrue(kw["authorize"]())
            self.assertTrue(kw["isolated"]())
            effects.append("cleanup")
            return True
        def write(_,name,old,new):
            effects.append(name)
            state[name]=new
        def run(**kw):
            args=dict(raw=self.raw,sig=self.sig,old_review=self.old_review,new_review=self.new_review,
                compatibility_sha256="f"*64,expected=self.expected,activation_id=self.aid,
                anchor=self.anchor,install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,
                operator_key=self.key,ids=self.ids,review_report_sha256=self.report,
                handoff_permit=permit(a.ISOLATE_HANDOFF_SCHEMA),directory=123,node_file="node",
                cleanup_old=True,establish_isolation=True,establish=establish,external_check=lambda:True,
                observe_inventory=lambda:(self.c,self.n),directory_check=lambda:True,
                live_check=lambda data,pins:data==self.data and not pins["publication_authorized"],
                isolation_check=lambda:isolated[0],snapshots_absent=lambda:True,clock=lambda:450)
            return a.handoff(self.path,**(args|kw))
        with patch.object(a.controller.resources,"node_id",return_value=self.new.data["node_id"]), \
             patch.object(a,"_read_root_pin_at",side_effect=lambda _,name:copy.deepcopy(state[name])), \
             patch.object(a,"_replace_root_pin",side_effect=write), \
             patch.object(a,"_clear_old_snapshots",side_effect=cleanup):
            for bad in (dict(handoff_permit=permit(a.CLEANUP_HANDOFF_SCHEMA)),
                        dict(external_check=lambda:False),dict(clock=lambda:500)):
                with self.assertRaises(Hold):
                    run(**bad)
            self.assertEqual(effects,[])
            result=run()
            self.assertEqual(effects,["isolate","cleanup",*a._PIN_NAMES])
            self.assertTrue(result["pins_durable"])
            self.assertFalse(result["publication_authorized"])
        print("U3_MONITORED_ISOLATE_SCOPE_BEFORE_CLEANUP_AND_PIN_EFFECTS PASS")

    def test_initial_lock_provision_signed_scope_and_empty_journal(self):
        import os
        ctx=self.install_ctx
        permit=self.sign(dict(schema=a.PROVISION_SCHEMA,**ctx,issued_at=100,expires_at=200),self.keyfile)
        effects=[]
        def provision(fd,*,authorize,name):
            self.assertTrue(authorize())
            effects.append(name)
            return True
        with tempfile.TemporaryDirectory() as initial, \
             patch.object(a,"os",wraps=os) as local_os, \
             patch.object(a.m,"verify_rendered",return_value=True), \
             patch.object(a,"_provision_publication_fence_at",side_effect=provision):
            # Simulate root only in this adapter; txn and signed release
            # readers still verify the real non-root fixture ownership.
            local_os.geteuid.return_value=0
            local_os.getegid.return_value=0
            def run(**kw):
                args=dict(provision_permit=permit,review=self.old_review,
                    observe_inventory=lambda roles:({},None),render=lambda:({},{}),
                    live_trust=lambda c,p:c==ctx and p==self.old,
                    preprovisioned=lambda:True,fence_check=lambda:True,
                    directory_check=lambda:True,clock=lambda:150)
                return a._provision_initial_locks(initial,123,*self.install_permit,self.key,
                    self.old_review["operator_pin"],ctx,**(args|kw))
            for bad in (dict(provision_permit=self.install_permit),dict(clock=lambda:200),
                        dict(fence_check=lambda:False),dict(preprovisioned=lambda:False),
                        dict(observe_inventory=lambda _:({"origin":{}},None))):
                with self.assertRaises(Hold):
                    run(**bad)
            self.assertEqual(effects,[])
            result=run()
            self.assertEqual(effects,[Path(a.OPERATION_FENCE).name,Path(a.controller.FENCE).name])
            self.assertTrue(result["locks_provisioned"])
            self.assertFalse(result["installation_authorized"])
            self.assertFalse(result["publication_authorized"])
            with txn.locked(initial) as journal:
                journal.begin(self.anchor,self.dep,self.old.manifest_sha256,"install_preprovisioned")
            count=len(effects)
            with self.assertRaises(Hold):
                run()
            self.assertEqual(len(effects),count)
        print("U3_MONITORED_INITIAL_LOCK_PROVISION_SCOPE_AND_JOURNAL_DENIAL PASS")

    def test_install_host_operation_publication_lock_order(self):
        from contextlib import contextmanager
        import monitored_install
        events=[]
        active=[]
        external=[True]
        @contextmanager
        def fence(path=a.controller.FENCE,*,exclusive=False):
            self.assertTrue(exclusive)
            events.append(("acquire",path))
            active.append(path)
            try:
                yield lambda:path in active
            finally:
                self.assertEqual(active.pop(),path)
                events.append(("release",path))
        def execute(state_dir,*args,**kw):
            self.assertEqual(state_dir,a.controller.STATE)
            self.assertEqual(active,[a.OPERATION_FENCE,a.controller.FENCE])
            self.assertTrue(kw["live_trust"](self.install_ctx,self.old))
            external[0]=False
            with self.assertRaises(Hold):
                kw["live_trust"](self.install_ctx,self.old)
            return "fixture"
        with patch.object(a.os,"geteuid",return_value=0), \
             patch.object(a.os,"getegid",return_value=0), \
             patch.object(a.controller,"publication_fence",side_effect=fence), \
             patch.object(monitored_install,"execute",side_effect=execute):
            result=a.install_host(*self.install_permit,self.key,self.old_review["operator_pin"],
                self.install_ctx,review=self.old_review,observe_inventory=lambda *_:None,
                render=lambda:None,create=lambda _:None,live_trust=lambda *_:True,
                preprovisioned=lambda:True,healthy=lambda _:True,fence_check=lambda:external[0])
            self.assertEqual(result,"fixture")
        self.assertEqual(events,[("acquire",a.OPERATION_FENCE),("acquire",a.controller.FENCE),
            ("release",a.controller.FENCE),("release",a.OPERATION_FENCE)])
        print("U3_MONITORED_HOST_INSTALL_LOCK_ORDER_AND_LOST_FENCE PASS")

    def test_fixed_host_operation_upgrade_activation_fence_and_callbacks(self):
        from contextlib import contextmanager
        active=[]
        external=[True]
        effects=[]
        @contextmanager
        def fence(path=a.controller.FENCE,*,exclusive=False):
            self.assertTrue(exclusive)
            active.append(path)
            try:
                yield lambda:path in active
            finally:
                self.assertEqual(active.pop(),path)
        def callback(*args,**kwargs):
            self.assertEqual(active,[a.OPERATION_FENCE,a.controller.FENCE])
            effects.append("callback")
            return "result"
        def loses_fence(*args):
            external[0]=False
            effects.append("lost")
            return True
        def exercise(state_dir,*args,**kw):
            self.assertEqual(state_dir,a.controller.STATE)
            self.assertEqual(active,[a.OPERATION_FENCE,a.controller.FENCE])
            self.assertEqual(kw["observe_inventory"](),"result")
            self.assertEqual(kw["directory_check"](),True)
            check_name="live_check" if "live_check" in kw else "live_trust"
            with self.assertRaises(Hold):
                kw[check_name]()
            with self.assertRaises(Hold):
                kw["observe_inventory"]()
            return "fixture"
        common=dict(observe_inventory=callback,fence_check=lambda:external[0])
        with patch.object(a.os,"geteuid",return_value=0), \
             patch.object(a.os,"getegid",return_value=0), \
             patch.object(a.controller,"publication_fence",side_effect=fence), \
             patch.object(a.m,"verify_directories",return_value=True), \
             patch.object(a.controller,"require_publication_unblocked",return_value=True), \
             patch.object(a,"_verify_host_publication_isolation",return_value=True), \
             patch.object(a,"_verify_preupgrade_isolation_permit",return_value=True), \
             patch.object(a.operations,"execute",side_effect=exercise) as run_op, \
             patch.object(a.upgrade,"execute",side_effect=exercise) as run_up, \
             patch.object(a,"activate",side_effect=exercise) as run_act:
            self.assertEqual(a.operation_host(*self.install_permit,self.key,self.old_review["operator_pin"],
                self.install_ctx,review=self.old_review,anchor=self.anchor,install_permit=self.install_permit,
                ids=self.old_ids,action=callback,observe_boundary=callback,live_trust=loses_fence,
                resume=True,**common),"fixture")
            self.assertTrue(run_op.call_args.kwargs["resume"])
            self.assertEqual(active,[])
            external[0]=True
            self.assertEqual(a.upgrade_host(*self.upgrade_permit,self.key,self.old_review["operator_pin"],
                self.expected,old_review=self.old_review,new_review=self.new_review,
                compatibility_sha256="f"*64,anchor=self.anchor,install_permit=self.install_permit,
                render=callback,action=callback,switch=callback,live_trust=loses_fence,
                healthy=callback,no_writers=callback,pair_capture=callback,pair_observe=callback,
                isolation_permit=(b"x",b"y"),resume=True,**common),"fixture")
            self.assertTrue(run_up.call_args.kwargs["resume"])
            self.assertEqual(active,[])
            external[0]=True
            self.assertEqual(a.activate_host(self.raw,self.sig,old_review=self.old_review,
                new_review=self.new_review,compatibility_sha256="f"*64,expected=self.expected,
                activation_id=self.aid,anchor=self.anchor,install_permit=self.install_permit,
                upgrade_permit=self.upgrade_permit,operator_key=self.key,ids=self.ids,
                review_report_sha256=self.report,live_check=loses_fence,**common),"fixture")
            self.assertEqual(active,[])
            self.assertEqual(effects,["callback","lost"]*3)
            for call in (run_op,run_up,run_act):
                self.assertEqual(call.call_count,1)
        print("U3_MONITORED_FIXED_HOST_MUTATION_BRIDGES_AND_LOST_FENCE PASS")

    def test_publication_inhibitor_persistent_replay_and_malformed_denial(self):
        import os
        from types import SimpleNamespace
        from contextlib import ExitStack
        real_fstat,real_stat=os.fstat,os.stat
        def root_metadata(s):
            return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_gid=0,
                st_nlink=s.st_nlink,st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            fence=path/Path(a.controller.FENCE).name
            marker=path/Path(a.controller.INHIBITOR).name
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with ExitStack() as stack:
                    if os.geteuid()!=0 or os.getegid()!=0:
                        stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                        stack.enter_context(patch.object(a.os,"getegid",return_value=0))
                        stack.enter_context(patch.object(a.os,"fstat",side_effect=lambda fd:root_metadata(real_fstat(fd))))
                        stack.enter_context(patch.object(a.os,"stat",side_effect=lambda *args,**kw:root_metadata(real_stat(*args,**kw))))
                    self.assertTrue(a.controller.require_publication_unblocked(fence))
                    with self.assertRaises(Hold):
                        a._persist_publication_inhibitor_at(fd,authorize=lambda:False)
                    self.assertTrue(a.controller.require_publication_unblocked(fence))
                    with patch.object(a.os,"fsync",side_effect=OSError("injected inhibitor fsync")),self.assertRaises(OSError):
                        a._persist_publication_inhibitor_at(fd,authorize=lambda:True)
                    with self.assertRaisesRegex(Hold,"cloud_publication_inhibited"):
                        a.controller.require_publication_unblocked(fence)
                    inode=real_stat(marker).st_ino
                    self.assertTrue(a._persist_publication_inhibitor_at(fd,authorize=lambda:True))
                    self.assertEqual(real_stat(marker).st_ino,inode)
                    self.assertTrue(a._verify_publication_inhibitor_at(fd))
                    marker.unlink()
                    marker.symlink_to(path/"missing")
                    with self.assertRaisesRegex(Hold,"cloud_publication_inhibited"):
                        a.controller.require_publication_unblocked(fence)
                    with self.assertRaises(OSError):
                        a._persist_publication_inhibitor_at(fd,authorize=lambda:True)
                    self.assertTrue(marker.is_symlink())
            finally:
                os.close(fd)
        print("U3_MONITORED_PERSISTENT_PUBLICATION_INHIBITOR_FSYNC_REPLAY PASS")

    def test_preupgrade_isolation_scope_and_activation_denial(self):
        from contextlib import nullcontext
        ctx=self.expected
        permit=self.sign(dict(schema=a.PREUPGRADE_ISOLATION_SCHEMA,**ctx,issued_at=201,expires_at=300),self.keyfile)
        self.assertEqual(a._verify_preupgrade_isolation_permit(*permit,self.key,
            self.old_review["operator_pin"],ctx,250)["schema"],a.PREUPGRADE_ISOLATION_SCHEMA)
        for raw,sig,expected,now in (
            (*self.upgrade_permit,ctx,250),(*permit,dict(ctx,transaction_id="8"*32),250),
            (*permit,ctx,300),(permit[0],b"\\0"*64,ctx,250)):
            with self.assertRaises(Hold):
                a._verify_preupgrade_isolation_permit(raw,sig,self.key,self.old_review["operator_pin"],expected,now)
        with patch.object(a,"_host_mutation_fence",return_value=nullcontext(lambda:True)), \
             patch.object(a,"_verify_host_publication_isolation",return_value=False), \
             patch.object(a,"activate") as activate:
            with self.assertRaises(Hold):
                a.activate_host(self.raw,self.sig,old_review=self.old_review,new_review=self.new_review,
                    compatibility_sha256="f"*64,expected=ctx,activation_id=self.aid,anchor=self.anchor,
                    install_permit=self.install_permit,upgrade_permit=self.upgrade_permit,operator_key=self.key,
                    ids=self.ids,review_report_sha256=self.report,observe_inventory=lambda:(self.c,self.n),
                    live_check=lambda *_:True,fence_check=lambda:True)
            activate.assert_not_called()
        print("U3_MONITORED_PREUPGRADE_ISOLATION_SCOPE_AND_ACTIVATION_DENIAL PASS")

    def test_restore_scope_and_loaded_unit_policy(self):
        activated=self.activate()
        ctx,_,_=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        ctx["units_sha256"]=txn.record_digest(a._reviewed_unit_digests(self.new))
        permit=self.sign(dict(schema=a.RESTORE_PUBLICATION_SCHEMA,**ctx,issued_at=400,expires_at=500),self.keyfile)
        self.assertEqual(a._verify_restore_permit(*permit,self.key,self.old_review["operator_pin"],ctx,450)["schema"],
                         a.RESTORE_PUBLICATION_SCHEMA)
        for raw,sig,context,now in (
            (*permit,ctx,500),(*permit,dict(ctx,units_sha256="8"*64),450),
            (*self.upgrade_permit,ctx,450)):
            with self.assertRaises(Hold):
                a._verify_restore_permit(raw,sig,self.key,self.old_review["operator_pin"],context,now)
        for unit in a.PUBLISH_UNITS:
            data=dict(Id=unit,LoadState="loaded",UnitFileState="disabled",ActiveState="inactive",
                SubState="dead",NeedDaemonReload="no",Job="",FragmentPath=str(Path(a._UNIT_INSTALL_ROOT)/unit),
                DropInPaths="")
            def raw(value):
                return "\n".join(k+"="+v for k,v in value.items())
            self.assertTrue(a._verify_restored_unit(unit,raw(data)))
            for change in (dict(DropInPaths="/etc/systemd/system/override.conf"),
                           dict(FragmentPath="/etc/systemd/system/"+unit),dict(Job="1"),
                           dict(ActiveState="active"),dict(NeedDaemonReload="yes"),dict(LoadState="masked")):
                with self.assertRaises(Hold):
                    a._verify_restored_unit(unit,raw(data|change))
        print("U3_MONITORED_RESTORE_SIGNED_SCOPE_AND_LOADED_UNIT_POLICY PASS")

    def test_restore_mask_prefix_and_last_inhibitor_effect(self):
        import os
        from types import SimpleNamespace
        from contextlib import ExitStack
        real_fstat,real_stat=os.fstat,os.stat
        def meta(s):
            return SimpleNamespace(st_mode=s.st_mode,st_uid=0,st_gid=0,st_nlink=s.st_nlink,
                st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino,st_ctime_ns=s.st_ctime_ns)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            marker=path/Path(a.controller.INHIBITOR).name
            try:
                with ExitStack() as stack:
                    if os.geteuid()!=0 or os.getegid()!=0:
                        stack.enter_context(patch.object(a.os,"geteuid",return_value=0))
                        stack.enter_context(patch.object(a.os,"getegid",return_value=0))
                        stack.enter_context(patch.object(a.os,"fstat",side_effect=lambda fd:meta(real_fstat(fd))))
                        stack.enter_context(patch.object(a.os,"stat",side_effect=lambda *args,**kw:meta(real_stat(*args,**kw))))
                    yes=lambda:True
                    self.assertTrue(a._persist_publication_inhibitor_at(fd,authorize=yes))
                    self.assertTrue(a._persist_masks_at(fd,authorize=yes))
                    with patch.object(a.os,"fsync",side_effect=OSError("lost unmask sync")),self.assertRaises(OSError):
                        a._remove_masks_at(fd,authorize=yes)
                    self.assertEqual(len([u for u in a.PUBLISH_UNITS if u in os.listdir(fd)]),3)
                    self.assertTrue(a._verify_publication_inhibitor_at(fd))
                    self.assertTrue(a._remove_masks_at(fd,authorize=yes))
                    with self.assertRaises(Hold):
                        a._release_publication_inhibitor_at(fd,authorize=lambda:False)
                    self.assertTrue(a._verify_publication_inhibitor_at(fd))
                    self.assertTrue(a._release_publication_inhibitor_at(fd,authorize=yes))
                    self.assertNotIn(marker.name,os.listdir(fd))
                    with self.assertRaises(FileNotFoundError):
                        a._release_publication_inhibitor_at(fd,authorize=yes)
            finally:
                os.close(fd)
        print("U3_MONITORED_RESTORE_MASK_PREFIX_AND_FINAL_INHIBITOR_RELEASE PASS")

    def test_restore_receipt_lost_unlink_observation_and_no_replay(self):
        import os
        from types import SimpleNamespace
        activated=self.activate()
        ctx,_,_=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        ctx["units_sha256"]=txn.record_digest(a._reviewed_unit_digests(self.new))
        permit=self.sign(dict(schema=a.RESTORE_PUBLICATION_SCHEMA,**ctx,issued_at=400,expires_at=500),self.keyfile)
        with tempfile.TemporaryDirectory() as root:
            directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            marker=Path(root)/Path(a.controller.INHIBITOR).name
            name=a._restore_receipt_name(ctx)
            effects=[]
            real_fstat=os.fstat
            def fstat(fd):
                s=real_fstat(fd)
                # Only receipt reader's group is simulated for hosted non-root.
                return SimpleNamespace(st_mode=s.st_mode,st_uid=s.st_uid,st_gid=0,
                    st_nlink=s.st_nlink,st_size=s.st_size,st_dev=s.st_dev,st_ino=s.st_ino,
                    st_mtime_ns=s.st_mtime_ns,st_ctime_ns=s.st_ctime_ns)
            def gate(*,released=False):
                return released==a._inhibitor_absent_at(directory)
            def units():
                effects.append("units")
                return True
            def lost(fd,*,authorize):
                self.assertTrue(authorize())
                self.assertEqual(a._read_restore_receipt(directory,ctx,self.key,
                    self.old_review["operator_pin"])["phase"],"prepared")
                marker.unlink()
                effects.append("unlink")
                raise OSError("lost inhibitor fsync")
            try:
                with patch.object(a,"os",SimpleNamespace(**(vars(os)|{"fstat":fstat}))):
                    def run(**kw):
                        args=dict(permit_raw=permit[0],permit_sig=permit[1],operator_key=self.key,
                            operator_pin=self.old_review["operator_pin"],authorized=gate,
                            restore_units=units,release_gate=gate)
                        return a._restore_with_receipt(directory,directory,ctx,**(args|kw))
                    with self.assertRaises(Hold):
                        run()
                    self.assertEqual(effects,[])
                    marker.touch()
                    with patch.object(a,"_release_publication_inhibitor_at",side_effect=lost):
                        with self.assertRaisesRegex(OSError,"lost inhibitor fsync"):
                            run()
                    self.assertEqual(effects,["units","unlink"])
                    with self.assertRaises(Hold):
                        run(release_gate=lambda **_:False)
                    final=run()
                    self.assertEqual(final["phase"],"committed")
                    self.assertEqual(run(),final)
                    self.assertEqual(effects,["units","unlink"])
                    marker.touch()
                    with self.assertRaises(Hold):
                        run()
                    self.assertEqual(effects,["units","unlink"])
            finally:
                os.close(directory)
        print("U3_MONITORED_RESTORE_RECEIPT_LOST_UNLINK_OBSERVE_NO_REPLAY PASS")

    def test_timer_restore_scope_and_forward_effects(self):
        activated=self.activate()
        ctx,_,_=a._handoff_context(self.old,self.new,self.expected,activated,self.raw,self.ids)
        digests=a._reviewed_unit_digests(self.new)
        ctx.update(units_sha256=txn.record_digest(digests),restore_receipt_sha256="d"*64)
        permit=self.sign(dict(schema=a.TIMER_RESTORE_SCHEMA,**ctx,issued_at=400,expires_at=500),self.keyfile)
        self.assertTrue(a._verify_timer_permit(*permit,self.key,self.old_review["operator_pin"],ctx,450))
        for p,c,now in ((permit,ctx,500),(permit,dict(ctx,restore_receipt_sha256="e"*64),450),
                        (self.upgrade_permit,ctx,450)):
            with self.assertRaises(Hold):
                a._verify_timer_permit(*p,self.key,self.old_review["operator_pin"],c,now)
        states=dict.fromkeys(a._TIMER_UNITS,("disabled","inactive"))
        effects=[]
        def show(unit):
            enabled,active=states.get(unit,("static","inactive"))
            props=dict(Id=unit,LoadState="loaded",UnitFileState=enabled,ActiveState=active,
                SubState="waiting" if active=="active" else "dead",NeedDaemonReload="no",Job="",
                FragmentPath=str(Path(a._UNIT_INSTALL_ROOT)/unit),DropInPaths="")
            return "\n".join(k+"="+v for k,v in props.items())
        def effect(operation,unit):
            effects.append((operation,unit))
            states[unit]=("enabled",states[unit][1]) if operation=="enable" else ("enabled","active")
            if len(effects)==1:
                raise OSError("lost timer enable result")
        with patch.object(a,"_verify_installed_units",return_value=True):
            with self.assertRaisesRegex(OSError,"lost timer enable result"):
                a._resume_timers(digests,authorize=lambda:True,show=show,effect=effect)
            with self.assertRaises(Hold):
                a._resume_timers(digests,authorize=lambda:False,show=show,effect=effect)
            self.assertTrue(a._resume_timers(digests,authorize=lambda:True,show=show,effect=effect))
            self.assertEqual(effects,[("enable",u) for u in a._TIMER_UNITS]+[("start",u) for u in a._TIMER_UNITS])
            self.assertTrue(a._resume_timers(digests,authorize=lambda:True,show=show,effect=effect))
            self.assertEqual(len(effects),4)
        print("U3_MONITORED_TIMER_SIGNED_SCOPE_FORWARD_ENABLE_START_NO_REPLAY PASS")

    def test_activated_lifecycle_requires_independent_history(self):
        activated=self.activate()
        ctx=dict(self.install_ctx,manifest_sha256=self.new.manifest_sha256,
                 release_sha256=self.t["new_release_sha256"],transaction_id="4"*32,
                 previous_transaction_id=self.aid,operation="stop")
        raw,sig=self.sign(dict(schema=auth.SCHEMA,**ctx,issued_at=400,expires_at=500),self.keyfile)
        effects=[]
        args=dict(review=self.new_review,anchor=self.anchor,install_permit=self.install_permit,
            ids=self.ids,observe_inventory=lambda:(self.c,self.n),action=lambda x:effects.append(x),
            observe_boundary=lambda _:True,live_trust=lambda c,p:True,
            directory_check=lambda:True,clock=lambda:450)
        for gate in (None,lambda *_:False):
            with self.assertRaises(Hold):
                op.execute(self.path,raw,sig,self.key,self.old_review["operator_pin"],ctx,
                    activation_check=gate,**args)
            self.assertEqual(effects,[])
            with txn.locked(self.path) as j:
                self.assertEqual(j.read(),activated)
        with txn.locked(self.path) as j:
            self.assertTrue(op.verify_history(j,activated,self.new,ctx,self.ids,self.anchor,
                activation_check=lambda journal,record:record==activated))
        print("U3_MONITORED_POST_ACTIVATION_HISTORY_REQUIRED_BEFORE_EFFECT PASS")

    def test_timer_service_transitions_are_bounded_and_not_completion(self):
        states=dict.fromkeys(a._TIMER_UNITS,("enabled","inactive"))
        service=next(u for u in a.PUBLISH_UNITS if u.endswith(".service"))
        sequence=[]
        effects=[]
        def props(unit,enabled,active,sub,job=""):
            values=dict(Id=unit,LoadState="loaded",UnitFileState=enabled,
                ActiveState=active,SubState=sub,NeedDaemonReload="no",Job=job,
                FragmentPath=str(Path(a._UNIT_INSTALL_ROOT)/unit),DropInPaths="")
            return "\n".join(k+"="+v for k,v in values.items())
        def show(unit):
            if unit in states:
                enabled,active=states[unit]
                return props(unit,enabled,active,"waiting" if active=="active" else "dead")
            if unit==service and sequence:
                active,sub,job=sequence.pop(0)
                return props(unit,"static",active,sub,job)
            return props(unit,"static","inactive","dead")
        def effect(operation,unit):
            self.assertEqual(operation,"start")
            self.assertFalse(sequence)
            effects.append(unit)
            states[unit]=("enabled","active")
            sequence.extend([("inactive","dead","12"),("activating","start","12"),
                             ("deactivating","stop-sigterm","12"),("inactive","dead","")])
        with patch.object(a,"_verify_installed_units",return_value=True), \
             patch.object(a.time,"sleep"):
            self.assertTrue(a._resume_timers({},authorize=lambda:True,show=show,effect=effect))
            self.assertEqual(effects,list(a._TIMER_UNITS))
            self.assertFalse(sequence)
            def stuck(unit):
                return props(unit,"static","activating","start","12") if unit==service else show(unit)
            with patch.object(a.time,"monotonic",side_effect=[0,36]):
                with self.assertRaisesRegex(Hold,"monitored_timer_service_settle_timeout"):
                    a._resume_timers({},authorize=lambda:True,show=stuck,effect=effect)
            self.assertEqual(effects,list(a._TIMER_UNITS))
        for active,sub in (("failed","failed"),("active","exited"),("deactivating","stop-sigkill")):
            with self.assertRaisesRegex(Hold,"monitored_timer_service_state"):
                a._timer_state(service,props(service,"static",active,sub))
        self.assertIsNone(a._timer_state(service,props(service,"static","inactive","dead")))
        print("U3_MONITORED_TIMER_TRANSIENT_SETTLE_TIMEOUT_AND_FAILURE_DENIAL PASS")

    def test_timer_reader_group_lookup_and_diagnostic_redaction(self):
        from types import SimpleNamespace
        from monitored_systemd_fixture import _safe_journal_error
        gid=a.controller.resources.READER_GROUP
        with patch.object(a.grp,"getgrgid",side_effect=KeyError(gid)):
            with self.assertRaisesRegex(Hold,"monitored_timer_reader_group_missing"):
                a._require_publication_reader_group()
        with patch.object(a.grp,"getgrgid",return_value=SimpleNamespace(gr_gid=gid,gr_name="reader")):
            self.assertTrue(a._require_publication_reader_group())
        with patch.object(a.grp,"getgrgid",return_value=SimpleNamespace(gr_gid=0,gr_name="root")):
            with self.assertRaisesRegex(Hold,"monitored_timer_reader_group_identity"):
                a._require_publication_reader_group()
        cases={
            "compose_plan.Hold: cloud_runtime_inventory":"cloud_runtime_inventory",
            "PermissionError: [Errno 13] secret path":"PermissionError 13",
            "FileNotFoundError: [Errno 2] secret path":"FileNotFoundError 2",
            "ModuleNotFoundError: No module named 'compose_plan'":"compose_plan",
            "Failed to determine group credentials: secret detail":"group_lookup",
            "unrecognized secret text":None,
        }
        for line,expected in cases.items():
            self.assertEqual(_safe_journal_error(line),expected)
        print("U3_MONITORED_READER_GROUP_REQUIRED_AND_DIAGNOSTIC_REDACTION PASS")

    def test_systemd_collected_service_and_typed_timer_evidence(self):
        import monitored_systemd_fixture as f
        unit=next(u for u in a.PUBLISH_UNITS if u.endswith(".service"))
        for code,expected in (("0","collected_or_unrecorded"),("1","exited_successfully")):
            with patch.object(f,"_systemctl",return_value="Result=success\nExecMainCode="+code+"\nExecMainStatus=0"):
                self.assertEqual(f._verify_service_exit(unit),expected)
        for result in ("Result=exit-code\nExecMainCode=1\nExecMainStatus=216",
                       "Result=success\nExecMainCode=2\nExecMainStatus=0",
                       "Result=success\nExecMainCode=0\nExecMainStatus=1",
                       "Result=success\nExecMainStatus=0"):
            with patch.object(f,"_systemctl",return_value=result):
                with self.assertRaisesRegex(Hold,"hosted_systemd_real_service_result"):
                    f._verify_service_exit(unit)
        for raw in ("t 0","t 123456789"):
            with patch.object(f,"_command",return_value=raw) as command:
                self.assertEqual(f._timer_last_trigger(a._TIMER_UNITS[0]),int(raw[2:]))
                self.assertEqual(command.call_args.args[-1],"LastTriggerUSecMonotonic")
        for raw in ("s 123","t -1","t 18446744073709551616","invalid"):
            with patch.object(f,"_command",return_value=raw):
                with self.assertRaisesRegex(Hold,"hosted_systemd_timer_trigger_format"):
                    f._timer_last_trigger(a._TIMER_UNITS[0])
        print("U3_SYSTEMD_COLLECTED_ONESHOT_AND_TYPED_TRIGGER_EVIDENCE PASS")
