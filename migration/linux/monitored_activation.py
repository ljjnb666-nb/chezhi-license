"""First monitored upgrade activation and internal pin persistence. No Docker effects.

An independently reviewed activation commits the new manifest to the existing
journal. The old installation and upgrade permits are historical evidence only.
The caller must independently retain both signed profiles, approval evidence
and enforce the actual host/DB/backup/fence boundary. No production CLI.
"""
import copy
from contextlib import contextmanager
import grp
import json
import os
import secrets
import stat
import time
import subprocess
from pathlib import Path

import monitored_upgrade as upgrade
import monitored_operation as operations
import monitored_manifest as m
import private_activation as proof
import private_upgrade_driver as driver
import deployment_txn as txn
import cloud_controller_publish as controller
import cloud_runtime_publish as runtime
from compose_plan import require, exact_keys, HEX, IDENTITY

def verify_lineage(journal,activation,record,raw,sig,*,old,new,transition,
                   expected,anchor,install_permit,upgrade_permit,operator_key,
                   operator_pin,review_key,review_pin,ids,review_report_sha256):
    require(exact_keys(expected,driver.CONTEXT) and expected["transition"]==transition
            and expected["old_manifest_sha256"]==old.manifest_sha256
            and expected["host_sha256"]==old.data["host_sha256"]
            and expected["deployment_id"]==old.base["deployment_id"]
            and m.nonzero(HEX,expected["database_sha256"])
            and m.nonzero(HEX,review_report_sha256),"monitored_activation_context")
    require(record["transaction_id"]==expected["transaction_id"]
            and record.get("previous_transaction_id")==expected["previous_transaction_id"]
            and record["manifest_sha256"]==old.manifest_sha256
            and record.get("upgrade_transition")==transition,
            "monitored_activation_upgrade_context")
    prior_ctx=dict(host_sha256=expected["host_sha256"],release_sha256=transition["old_release_sha256"],
        database_sha256=expected["database_sha256"],manifest_sha256=old.manifest_sha256,
        deployment_id=expected["deployment_id"],transaction_id=anchor,
        previous_transaction_id=None,operation="install_preprovisioned")
    operations.verify_anchor_permit(old,prior_ctx,anchor,operator_key,operator_pin,install_permit)
    permit_raw,permit_sig=upgrade_permit
    require(isinstance(permit_raw,bytes) and 0<len(permit_raw)<=8192,
            "monitored_activation_upgrade_permit_size")
    permit=m.v.parse(permit_raw)
    # Historical verification is deliberately not live execution authority.
    require(isinstance(permit,dict),"monitored_activation_upgrade_permit")
    driver.verify(permit_raw,permit_sig,operator_key,operator_pin,expected,permit.get("issued_at"))
    data=proof.verify_proof(raw,sig,review_key,review_pin,activation,record,
        ids=ids,images=new.images,db_digest=expected["database_sha256"],
        host=expected["host_sha256"],release=transition["new_release_sha256"])
    require(data["old_ids"]==expected["old_ids"] and data["old_images"]==old.images
            and data["system_identifier"]==expected["system_identifier"]
            and data["review_report_sha256"]==review_report_sha256,
            "monitored_activation_review_binding")
    prior=txn.archive_record(journal.directory,record["previous_transaction_id"])
    require(prior is not None and txn.predecessor_matches(prior,record)
            and prior["operation"] in txn.RUNNING_OPERATIONS,
            "monitored_activation_predecessor")
    require(operations.verify_history(journal,prior,old,prior_ctx,expected["old_ids"],anchor) is True,
            "monitored_activation_install_lineage")
    return data

def activate(state_dir,raw,sig,*,old_review,new_review,compatibility_sha256,
             expected,activation_id,anchor,install_permit,upgrade_permit,operator_key,
             ids,review_report_sha256,observe_inventory,live_check,
             directory_check=m.verify_directories):
    old_review,new_review=dict(old_review),dict(new_review)
    expected,ids=copy.deepcopy(expected),dict(ids)
    old,new,t,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    review_key,review_pin=new_review["key"],new_review["review_pin"]
    operator_pin=old_review["operator_pin"]
    require(exact_keys(expected,driver.CONTEXT) and m.nonzero(IDENTITY,activation_id)
            and activation_id not in (anchor,expected["transaction_id"],expected["previous_transaction_id"])
            and all(callable(x) for x in (observe_inventory,live_check,directory_check)),
            "monitored_activation_parameters")
    with txn.locked(state_dir) as journal:
        current=journal.read()
        require(current is not None,"monitored_activation_missing")
        uid=expected["transaction_id"]
        replay=current["transaction_id"]==activation_id
        record=txn.archive_record(journal.directory,uid) if replay else current
        require(record is not None and record["operation"]=="upgrade"
                and record["phase"]=="committed" and record["transaction_id"]==uid,
                "monitored_activation_committed_upgrade")
        proposed=dict(schema=txn.SCHEMA,transaction_id=activation_id,
            deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256,
            operation="activate_upgrade",phase="committed",previous_transaction_id=uid,
            receipts=[dict(step="verify_active_release",evidence_sha256=txn.record_digest(
                [record,activation_id,new.manifest_sha256,m.trust.sha(raw)]))])
        def verify(observed):
            require(observed==record and journal.read()==current,
                    "monitored_activation_record_changed")
            require(upgrade.transition(old_review,new_review,compatibility_sha256)[:3]==(old,new,t)
                    and directory_check() is True,"monitored_activation_live_profiles")
            data=verify_lineage(journal,proposed,observed,raw,sig,old=old,new=new,transition=t,
                expected=expected,anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
                operator_key=operator_key,operator_pin=operator_pin,review_key=review_key,review_pin=review_pin,
                ids=ids,review_report_sha256=review_report_sha256)
            report=m.verify_inventory(new,*observe_inventory())
            require(report["lifecycle"]=="running" and report["container_ids"]==ids,
                    "monitored_activation_running_target")
            candidate=upgrade.pin_candidate(old,new,expected["old_ids"],report,observed)
            require(live_check(copy.deepcopy(data),copy.deepcopy(candidate)) is True
                    and m.verify_inventory(new,*observe_inventory())==report
                    and journal.read()==current,"monitored_activation_live_hold")
            return m.trust.sha(raw)
        return journal.activate_upgrade(uid,activation_id,new.base["deployment_id"],
                                        new.manifest_sha256,verify=verify)

def verify_publisher_pins(profile,ids,*,node_file,controller_file,runtime_file):
    """Read-only gate for new lifecycle callers after independent activation.

    Runtime publisher checks both pins; the controller checks its own pin.
    Both publishers reject the persistent inhibitor. The node remains unchanged. No provision, repair or auto-rotation.
    Callers must also verify the active journal and hold the external fence.
    """
    expected=dict(deployment_id=profile.base["deployment_id"],manifest_sha256=profile.manifest_sha256)
    runtime_expected=dict(expected,ids=dict(ids),images=profile.images)
    for _ in range(2):
        require(controller.resources.node_id(node_file)==profile.data["node_id"]
                and controller.binding(controller_file)==expected
                and runtime.read_pin(runtime_file)==runtime_expected,
                "monitored_activation_publisher_pins")
    return True


def observe_handoff(old,new,old_ids,new_ids,*,node_file,controller_file,runtime_file):
    """Classify only an observed, stable prefix of a runtime-first pin handoff.

    Profiles and container IDs must already be independently verified against
    signed activation and live inventory. The caller must hold the external
    fence and suspend/drain both publishers. This is not an authorization,
    durable recovery receipt, or permission to resume publication. No writes.
    """
    old_c=dict(deployment_id=old.base["deployment_id"],manifest_sha256=old.manifest_sha256)
    new_c=dict(deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256)
    require(old_c["deployment_id"]==new_c["deployment_id"] and old_c!=new_c
            and old.data["node_id"]==new.data["node_id"],"monitored_handoff_identity")
    old_r=runtime.validate(dict(old_c,ids=dict(old_ids),images=old.images))
    new_r=runtime.validate(dict(new_c,ids=dict(new_ids),images=new.images))
    require(all(new_ids[r] not in old_ids.values() if old.images[r]!=new.images[r]
                else new_ids[r]==old_ids[r] for r in runtime.ROLES),
            "monitored_handoff_container_lineage")
    def read():
        require(controller.resources.node_id(node_file)==old.data["node_id"],
                "monitored_handoff_node")
        c=controller.binding(controller_file)
        r=runtime.read_pin(runtime_file)
        if c==old_c and r==old_r:
            return "old"
        if c==old_c and r==new_r:
            return "runtime_replaced"
        if c==new_c and r==new_r:
            return "new"
        require(False,"monitored_handoff_unexpected_pair")
    before=read()
    require(read()==before,"monitored_handoff_changed")
    return before


# Internal persistence primitive only. No production caller is wired.
_PIN_NAMES=("cloud-runtime-binding.json","cloud-controller-binding.json")

def _root_pin_metadata(s):
    return (stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0
            and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400
            and 0<s.st_size<=4096)

def _read_root_pin_at(directory,name):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
               dir_fd=directory)
    try:
        s=os.fstat(fd)
        require(_root_pin_metadata(s),"monitored_pin_file")
        raw=os.read(fd,4097)
        require(len(raw)==s.st_size,"monitored_pin_size")
        data=m.v.parse(raw)
        # Reading can legitimately update atime; bind identity and write metadata.
        after=os.fstat(fd)
        fields=("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink",
                "st_size","st_mtime_ns","st_ctime_ns")
        require(all(getattr(s,k)==getattr(after,k) for k in fields),
                "monitored_pin_read_changed")
        return data
    finally:
        os.close(fd)

def _validate_pin(name,data):
    require(name in _PIN_NAMES,"monitored_pin_name")
    if name==_PIN_NAMES[0]:
        runtime.validate(data)
    else:
        require(exact_keys(data,("deployment_id","manifest_sha256"))
                and m.nonzero(IDENTITY,data["deployment_id"])
                and m.nonzero(HEX,data["manifest_sha256"]),"monitored_pin_controller")
    return data

def _replace_root_pin(directory,name,previous,target):
    """Persist one existing pin, or confirm its already durable target.

    directory is a trusted, already opened root-owned directory descriptor.
    Caller must hold the external exclusive fence, verify live signed
    activation and suspend/drain publishers. This primitive is NOT that gate.
    It never creates missing pins, changes node identity, or enables publishers.
    A failed fsync or unexpected file propagates HOLD/error; no rollback.
    """
    require(os.geteuid()==0 and os.getegid()==0,"monitored_pin_root")
    s=os.fstat(directory)
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
            and not (stat.S_IMODE(s.st_mode)&0o022),"monitored_pin_directory")
    previous=_validate_pin(name,copy.deepcopy(previous))
    target=_validate_pin(name,copy.deepcopy(target))
    require(previous["deployment_id"]==target["deployment_id"]
            and previous["manifest_sha256"]!=target["manifest_sha256"],"monitored_pin_transition")
    current=_read_root_pin_at(directory,name)
    require(current in (previous,target),"monitored_pin_unexpected")
    if current==target:
        # A prior rename may have become visible before directory fsync failed.
        os.fsync(directory)
        require(_read_root_pin_at(directory,name)==target,"monitored_pin_replay_changed")
        return
    raw=(json.dumps(target,separators=(",",":"),sort_keys=True)+"\n").encode("ascii")
    require(0<len(raw)<=4096,"monitored_pin_serialized_size")
    temp=None
    try:
        candidate=".pin-"+secrets.token_hex(16)
        fd=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o400,dir_fd=directory)
        temp=candidate
        try:
            os.fchown(fd,0,0)
            os.fchmod(fd,0o400)
            with os.fdopen(fd,"wb",closefd=False) as stream:
                stream.write(raw)
                stream.flush()
            os.fsync(fd)
            require(_root_pin_metadata(os.fstat(fd)),"monitored_pin_temp_metadata")
        finally:
            os.close(fd)
        require(_read_root_pin_at(directory,name)==previous,"monitored_pin_before_replace")
        os.replace(temp,name,src_dir_fd=directory,dst_dir_fd=directory)
        temp=None
        os.fsync(directory)
        require(_read_root_pin_at(directory,name)==target,"monitored_pin_after_replace")
    finally:
        if temp is not None:
            os.unlink(temp,dir_fd=directory)


HANDOFF_SCHEMA="chezhi.monitored.pin-handoff.v1"
CLEANUP_HANDOFF_SCHEMA="chezhi.monitored.pin-handoff-cleanup.v1"
ISOLATE_HANDOFF_SCHEMA="chezhi.monitored.pin-handoff-isolate-cleanup.v1"
HANDOFF_FIELDS=("host_sha256","database_sha256","node_id","deployment_id",
                "activation_id","activation_record_sha256","proof_sha256",
                "old_pins_sha256","new_pins_sha256")

def _handoff_context(old,new,expected,activation,raw,ids):
    def pins(profile,container_ids):
        binding=dict(deployment_id=profile.base["deployment_id"],
                     manifest_sha256=profile.manifest_sha256)
        return dict(controller=binding,runtime=runtime.validate(
            dict(binding,ids=dict(container_ids),images=profile.images)))
    before,after=pins(old,expected["old_ids"]),pins(new,ids)
    context=dict(host_sha256=expected["host_sha256"],database_sha256=expected["database_sha256"],
        node_id=new.data["node_id"],deployment_id=new.base["deployment_id"],
        activation_id=activation["transaction_id"],activation_record_sha256=txn.record_digest(activation),
        proof_sha256=m.trust.sha(raw),old_pins_sha256=txn.record_digest(before),
        new_pins_sha256=txn.record_digest(after))
    return context,before,after

def verify_handoff_permit(raw,sig,key,pin,context,now,*,cleanup_old=False,establish_isolation=False):
    require(type(cleanup_old) is bool and type(establish_isolation) is bool
            and (not establish_isolation or cleanup_old),"monitored_handoff_scope")
    schema=ISOLATE_HANDOFF_SCHEMA if establish_isolation else (CLEANUP_HANDOFF_SCHEMA if cleanup_old else HANDOFF_SCHEMA)
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"monitored_handoff_permit_size")
    m.trust.verify_signature(raw,sig,key,pin)
    permit=m.v.parse(raw)
    require(exact_keys(context,HANDOFF_FIELDS)
            and exact_keys(permit,("schema",*HANDOFF_FIELDS,"issued_at","expires_at"))
            and permit["schema"]==schema
            and all(permit[k]==context[k] for k in HANDOFF_FIELDS),"monitored_handoff_permit_binding")
    issued,expires=permit["issued_at"],permit["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,
            "monitored_handoff_permit_time")
    return permit

def handoff(state_dir,raw,sig,*,old_review,new_review,compatibility_sha256,
            expected,activation_id,anchor,install_permit,upgrade_permit,operator_key,
            ids,review_report_sha256,handoff_permit,directory,node_file,
            observe_inventory,live_check,isolation_check,snapshots_absent,
            directory_check=m.verify_directories,clock=lambda:int(time.time()),
            cleanup_old=False,establish_isolation=False,establish=None,external_check=None):
    """Reviewed adapter only; no CLI or publication enable.

    The independently trusted directory fd and node file must be held under
    the external host fence for the entire call. isolation_check must attest
    durable suspension/drain of both publishers, including across reboot;
    snapshots_absent must verify old controller/runtime snapshots are absent.
    Neither callback may grant authority or be a constant in production.
    The committed activation, current signed permit and live observations
    are rechecked before each effect, including replay. No reverse writes.
    """
    old_review,new_review=dict(old_review),dict(new_review)
    expected,ids=copy.deepcopy(expected),dict(ids)
    old,new,t,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    require(exact_keys(expected,driver.CONTEXT) and m.nonzero(IDENTITY,activation_id)
            and all(callable(x) for x in (observe_inventory,live_check,isolation_check,
                snapshots_absent,directory_check,clock)),"monitored_handoff_parameters")
    require(type(cleanup_old) is bool and type(establish_isolation) is bool
            and (not establish_isolation or (cleanup_old and callable(establish) and callable(external_check))),
            "monitored_handoff_scope")
    permit_raw,permit_sig=handoff_permit
    with txn.locked(state_dir) as journal:
        current=journal.read()
        uid=expected["transaction_id"]
        record=txn.archive_record(journal.directory,uid)
        require(current is not None and record is not None
                and record["phase"]=="committed" and record["operation"]=="upgrade",
                "monitored_handoff_activation_required")
        proposed=dict(schema=txn.SCHEMA,transaction_id=activation_id,
            deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256,
            operation="activate_upgrade",phase="committed",previous_transaction_id=uid,
            receipts=[dict(step="verify_active_release",evidence_sha256=txn.record_digest(
                [record,activation_id,new.manifest_sha256,m.trust.sha(raw)]))])
        require(current==proposed,"monitored_handoff_activation_binding")
        context,before,after=_handoff_context(old,new,expected,current,raw,ids)
        def authorized(*,require_absent=True,require_isolated=True):
            verify_handoff_permit(permit_raw,permit_sig,operator_key,
                old_review["operator_pin"],context,clock(),cleanup_old=cleanup_old,establish_isolation=establish_isolation)
            txn.require_backup_clear(journal.directory)
            require(journal.read()==current and
                    upgrade.transition(old_review,new_review,compatibility_sha256)[:3]==(old,new,t)
                    and directory_check() is True and (not establish_isolation or external_check() is True)
                    and (not require_isolated or isolation_check() is True)
                    and (not require_absent or snapshots_absent() is True)
                    and controller.resources.node_id(node_file)==new.data["node_id"],
                    "monitored_handoff_live_boundary")
            data=verify_lineage(journal,current,record,raw,sig,old=old,new=new,transition=t,
                expected=expected,anchor=anchor,install_permit=install_permit,
                upgrade_permit=upgrade_permit,operator_key=operator_key,
                operator_pin=old_review["operator_pin"],review_key=new_review["key"],
                review_pin=new_review["review_pin"],ids=ids,review_report_sha256=review_report_sha256)
            report=m.verify_inventory(new,*observe_inventory())
            require(report["lifecycle"]=="running" and report["container_ids"]==ids,
                    "monitored_handoff_inventory")
            candidate=upgrade.pin_candidate(old,new,expected["old_ids"],report,record)
            require(live_check(copy.deepcopy(data),copy.deepcopy(candidate)) is True
                    and m.verify_inventory(new,*observe_inventory())==report
                    and journal.read()==current and (not establish_isolation or external_check() is True)
                    and (not require_isolated or isolation_check() is True)
                    and (not require_absent or snapshots_absent() is True)
                    and controller.resources.node_id(node_file)==new.data["node_id"],
                    "monitored_handoff_live_changed")
            verify_handoff_permit(permit_raw,permit_sig,operator_key,
                old_review["operator_pin"],context,clock(),cleanup_old=cleanup_old,establish_isolation=establish_isolation)
            return True
        def prefix():
            c=_read_root_pin_at(directory,_PIN_NAMES[1])
            r=_read_root_pin_at(directory,_PIN_NAMES[0])
            if c==before["controller"] and r==before["runtime"]:
                return "old"
            if c==before["controller"] and r==after["runtime"]:
                return "runtime_replaced"
            if c==after["controller"] and r==after["runtime"]:
                return "new"
            require(False,"monitored_handoff_unexpected_pair")
        authorized(require_absent=not cleanup_old,require_isolated=not establish_isolation)
        initial=prefix()
        require(prefix()==initial,"monitored_handoff_changed")
        if establish_isolation:
            def authorize_isolation():
                require(authorized(require_absent=False,require_isolated=False) is True
                        and prefix()==initial and prefix()==initial,"monitored_handoff_isolate_changed")
                return True
            require(establish(authorize_isolation) is True,"monitored_handoff_isolate")
            authorized(require_absent=initial!="old")
            require(prefix()==initial,"monitored_handoff_isolate_prefix")
        if cleanup_old and initial=="old":
            def cleanup_authorized():
                require(authorized(require_absent=False) is True and prefix()=="old"
                        and prefix()=="old","monitored_handoff_cleanup_prefix")
                return True
            require(_clear_old_snapshots(old,authorize=cleanup_authorized,
                        isolated=isolation_check) is True,"monitored_handoff_cleanup")
        # A partially switched identity must never be accompanied by stale files.
        authorized()
        require(prefix()==initial,"monitored_handoff_cleanup_changed")
        # Even an already-visible target is fsynced before proceeding.
        _replace_root_pin(directory,_PIN_NAMES[0],before["runtime"],after["runtime"])
        authorized()
        require(prefix() in ("runtime_replaced","new"),"monitored_handoff_runtime_boundary")
        _replace_root_pin(directory,_PIN_NAMES[1],before["controller"],after["controller"])
        authorized()
        require(prefix()=="new" and prefix()=="new","monitored_handoff_final_boundary")
        return dict(activation_id=activation_id,manifest_sha256=new.manifest_sha256,
                    pins_durable=True,publication_authorized=False)


# Read-only verification of independently established persistent systemd masks.
# No automatic mask/unmask, daemon reload, stop, start or arbitrary shell.
PUBLISH_UNITS=tuple("chezhi-cloud-"+role+"-publish."+kind
                    for role in ("controller","runtime") for kind in ("service","timer"))
_MASK_ROOT="/etc/systemd/system"
_UNIT_PROPERTIES=("Id","LoadState","UnitFileState","ActiveState","SubState","NeedDaemonReload","Job")

def _systemd_show(unit):
    require(unit in PUBLISH_UNITS,"monitored_isolation_unit")
    result=subprocess.run(["/usr/bin/systemctl","--system","show","--all",
        "--property="+",".join(_UNIT_PROPERTIES),"--",unit],
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=10,check=True)
    require(len(result.stdout)<=4096,"monitored_isolation_output")
    return result.stdout.decode("utf-8")

def _persistent_masks(root):
    require(root==str(Path(root).resolve(strict=True)),"monitored_isolation_mask_path")
    for path in (Path(root),*Path(root).parents):
        info=path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
                and not info.st_mode&0o022,"monitored_isolation_mask_directory")
    result=[]
    for unit in PUBLISH_UNITS:
        path=Path(root)/unit
        info=path.lstat()
        require(stat.S_ISLNK(info.st_mode) and info.st_uid==info.st_gid==0
                and os.readlink(path)=="/dev/null","monitored_isolation_persistent_mask")
        result.append((info.st_dev,info.st_ino,info.st_ctime_ns))
    return tuple(result)

def _verify_unit_drained(unit,raw):
    require(isinstance(raw,str) and len(raw)<=4096,"monitored_isolation_show")
    data={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        require(sep=="=" and key in _UNIT_PROPERTIES and key not in data,
                "monitored_isolation_properties")
        data[key]=value
    require(exact_keys(data,_UNIT_PROPERTIES) and data["Id"]==unit
            and data["LoadState"]=="masked" and data["UnitFileState"]=="masked"
            and data["ActiveState"]=="inactive" and data["SubState"]=="dead"
            and data["NeedDaemonReload"]=="no" and data["Job"] in ("","0"),
            "monitored_isolation_not_drained")

def verify_systemd_isolation():
    """Fixed host observation, not permission to change systemd or publish.

    Both services and timers must have persistent (not runtime) root masks,
    no pending jobs, and an inactive loaded state. Caller still holds a
    separately enforced host fence and excludes direct/manual publishers.
    """
    require(os.geteuid()==0,"monitored_isolation_root")
    before=_persistent_masks(_MASK_ROOT)
    for _ in range(2):
        for unit in PUBLISH_UNITS:
            _verify_unit_drained(unit,_systemd_show(unit))
        require(_persistent_masks(_MASK_ROOT)==before,"monitored_isolation_mask_changed")
    return True

def _snapshot_directory(path):
    require(str(Path(path).resolve(strict=True))==path,"monitored_snapshot_path")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==0
                and info.st_gid==controller.resources.READER_GROUP
                and stat.S_IMODE(info.st_mode)==0o750,"monitored_snapshot_directory")
        return fd
    except BaseException:
        os.close(fd)
        raise

def _snapshot_specs():
    return ((controller.DIRECTORY,controller.NAME,controller.SCHEMA),
            (runtime.DIRECTORY,runtime.NAME,runtime.SCHEMA))

def _old_snapshot_at(fd,name,schema,identity):
    try:
        file=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        info=os.fstat(file)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0
                and info.st_gid==controller.resources.READER_GROUP
                and stat.S_IMODE(info.st_mode)==0o640 and info.st_nlink==1
                and 0<info.st_size<=4096,"monitored_snapshot_file")
        raw=os.read(file,4097)
        require(len(raw)==info.st_size,"monitored_snapshot_size")
        data=m.v.parse(raw)
        require(isinstance(data,dict) and data.get("schema")==schema
                and all(data.get(k)==v for k,v in identity.items()),
                "monitored_snapshot_unexpected_identity")
        after=os.fstat(file)
        fields=("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink",
                "st_size","st_mtime_ns","st_ctime_ns")
        require(all(getattr(info,k)==getattr(after,k) for k in fields),
                "monitored_snapshot_changed")
        return tuple(getattr(after,k) for k in fields)
    finally:
        os.close(file)

def snapshots_absent():
    """Only fixed controller/runtime snapshots; host metrics are untouched."""
    for path,name,_ in _snapshot_specs():
        fd=_snapshot_directory(path)
        try:
            try:
                os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:
                continue
            return False
        finally:
            os.close(fd)
    return True

def _clear_old_snapshots(profile,*,authorize,isolated=verify_systemd_isolation):
    """Internal cleanup primitive, no CLI; only a fresh authorized adapter.

    authorize must recheck a live signed handoff approval and the host fence
    before every effect. Never infer authorization from the old snapshot.
    Verify both old files first, then remove only exact expected identities;
    replay accepts absent files and fsyncs their directories again.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(authorize)
            and callable(isolated),"monitored_snapshot_root")
    identity=dict(node_id=profile.data["node_id"],deployment_id=profile.base["deployment_id"],
                  manifest_sha256=profile.manifest_sha256)
    def gate():
        require(authorize() is True and isolated() is True,"monitored_snapshot_cleanup_gate")
    opened=[]
    try:
        gate()
        for path,name,schema in _snapshot_specs():
            fd=_snapshot_directory(path)
            opened.append((fd,name,schema))
        expected=[_old_snapshot_at(fd,name,schema,identity) for fd,name,schema in opened]
        for (fd,name,schema),observed in zip(opened,expected):
            gate()
            require(_old_snapshot_at(fd,name,schema,identity)==observed,
                    "monitored_snapshot_cleanup_changed")
            if observed is not None:
                os.unlink(name,dir_fd=fd)
            os.fsync(fd)
            require(_old_snapshot_at(fd,name,schema,identity) is None,
                    "monitored_snapshot_cleanup_present")
        gate()
        require(snapshots_absent(),"monitored_snapshot_cleanup_final")
        return True
    finally:
        for fd,_,_ in opened:
            os.close(fd)

def _open_host_pin_directory():
    """Fixed host custody path, never selected from a permit or profile."""
    path=Path(controller.BINDING).parent
    require(str(path)=="/etc/chezhi" and path.resolve(strict=True)==path,
            "monitored_host_pin_path")
    for parent in (path,*path.parents):
        s=parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
                and not s.st_mode&0o022,"monitored_host_pin_directory")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=path.lstat()
        opened=os.fstat(fd)
        require((before.st_dev,before.st_ino)==(opened.st_dev,opened.st_ino)
                and stat.S_ISDIR(opened.st_mode) and opened.st_uid==opened.st_gid==0
                and not opened.st_mode&0o022,"monitored_host_pin_open")
        return fd
    except BaseException:
        os.close(fd)
        raise

def handoff_host(raw,sig,*,old_review,new_review,compatibility_sha256,
                 expected,activation_id,anchor,install_permit,upgrade_permit,
                 operator_key,ids,review_report_sha256,handoff_permit,
                 observe_inventory,live_check,fence_check,establish_isolation=False):
    """Root host adapter; optional separately signed persistent isolation, no CLI.

    A reviewed caller holds the independent exclusive host fence throughout.
    fence_check must prove it remains held and excludes direct publishers.
    Real systemd masks, node, fixed pin/snapshot paths and state directory
    cannot be substituted by the caller. New isolation scope allows masks;
    no mask release, publisher enable or production CLI.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(fence_check)
            and type(establish_isolation) is bool,
            "monitored_host_handoff_root")
    require(fence_check() is True,"monitored_host_handoff_external_fence")
    with host_operation_fence(fence_check) as operation_locked, \
         controller.publication_fence(exclusive=True) as publication_locked:
        return _handoff_host_locked(raw,sig,old_review=old_review,new_review=new_review,
            compatibility_sha256=compatibility_sha256,expected=expected,activation_id=activation_id,
            anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
            operator_key=operator_key,ids=ids,review_report_sha256=review_report_sha256,
            handoff_permit=handoff_permit,observe_inventory=observe_inventory,live_check=live_check,
            fence_check=operation_locked,publication_locked=publication_locked,
            establish_isolation=establish_isolation)

def _handoff_host_locked(raw,sig,*,old_review,new_review,compatibility_sha256,
                         expected,activation_id,anchor,install_permit,upgrade_permit,
                         operator_key,ids,review_report_sha256,handoff_permit,
                         observe_inventory,live_check,fence_check,publication_locked,establish_isolation):
    def external():
        require(publication_locked() is True and fence_check() is True,
                "monitored_host_handoff_external_fence")
        return True
    def isolated():
        require(publication_locked() is True and fence_check() is True
                and _verify_publication_inhibitor_at(fd) is True
                and verify_systemd_isolation() is True and fence_check() is True
                and publication_locked() is True,"monitored_host_handoff_fence")
        return True
    require(external() is True,"monitored_host_handoff_external_fence")
    fd=_open_host_pin_directory()
    try:
        if not establish_isolation:
            require(isolated() is True,"monitored_host_handoff_isolation")
        def establish(authorize):
            require(_persist_publication_inhibitor_at(fd,authorize=authorize) is True,
                    "monitored_host_handoff_inhibitor")
            return _establish_systemd_isolation(authorize)
        return handoff(controller.STATE,raw,sig,old_review=old_review,new_review=new_review,
            compatibility_sha256=compatibility_sha256,expected=expected,
            activation_id=activation_id,anchor=anchor,install_permit=install_permit,
            upgrade_permit=upgrade_permit,operator_key=operator_key,ids=ids,
            review_report_sha256=review_report_sha256,handoff_permit=handoff_permit,
            directory=fd,node_file=controller.resources.NODE_FILE,
            observe_inventory=observe_inventory,live_check=live_check,
            isolation_check=isolated,snapshots_absent=snapshots_absent,cleanup_old=True,
            establish_isolation=establish_isolation,establish=establish,
            external_check=external)
    finally:
        os.close(fd)

def _trusted_root_directory(path):
    s=os.fstat(path)
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
            and not s.st_mode&0o022,"monitored_host_root_directory")

OPERATION_FENCE="/etc/chezhi/cloud-operation.lock"
PROVISION_SCHEMA="chezhi.monitored.initial-lock-provision.v1"

def _provision_publication_fence_at(directory,*,authorize,name=None):
    """Installer primitive; caller separately authorizes initial provisioning.

    Never truncate, replace or unlink a lock, including after an uncertain
    fsync. A reviewed installer holds exclusive initial host custody; this
    is not an automatic repair of a running installation.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(authorize),
            "monitored_fence_provision_root")
    _trusted_root_directory(directory)
    name=Path(controller.FENCE).name if name is None else name
    require(name in (Path(controller.FENCE).name,Path(OPERATION_FENCE).name),
            "monitored_fence_provision_name")
    require(authorize() is True,"monitored_fence_provision_authority")
    try:
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o400,dir_fd=directory)
    except FileExistsError:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                   dir_fd=directory)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0
                and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400 and s.st_size==0
                and os.path.samestat(s,os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "monitored_fence_provision_file")
        os.fsync(fd)
        os.fsync(directory)
        require(authorize() is True and os.path.samestat(s,os.stat(name,dir_fd=directory,
                    follow_symlinks=False)),"monitored_fence_provision_changed")
        return True
    finally:
        os.close(fd)

def _mask_state_at(directory,unit):
    require(unit in PUBLISH_UNITS,"monitored_isolation_unit")
    try:
        info=os.stat(unit,dir_fd=directory,follow_symlinks=False)
    except FileNotFoundError:
        return None
    require(stat.S_ISLNK(info.st_mode) and info.st_uid==info.st_gid==0
            and os.readlink(unit,dir_fd=directory)=="/dev/null",
            "monitored_isolation_mask_conflict")
    return (info.st_dev,info.st_ino,info.st_ctime_ns)

def _persist_masks_at(directory,*,authorize):
    """Persist all four masks or an observable forward-only prefix.

    A pre-existing non-mask unit at this path is a hard conflict, not a
    file to rename or overwrite. No implicit unmask or rollback.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(authorize),
            "monitored_isolation_root")
    _trusted_root_directory(directory)
    require(authorize() is True,"monitored_isolation_authority")
    before={unit:_mask_state_at(directory,unit) for unit in PUBLISH_UNITS}
    # Timers first, then services. All conflicts checked before first write.
    ordered=sorted(PUBLISH_UNITS,key=lambda unit:not unit.endswith(".timer"))
    for unit in ordered:
        require(authorize() is True and _mask_state_at(directory,unit)==before[unit],
                "monitored_isolation_mask_changed")
        if before[unit] is None:
            os.symlink("/dev/null",unit,dir_fd=directory)
        os.fsync(directory)
        require(_mask_state_at(directory,unit) is not None,"monitored_isolation_mask_missing")
    require(authorize() is True and all(_mask_state_at(directory,u) is not None for u in PUBLISH_UNITS),
            "monitored_isolation_mask_final")
    return True

def _fixed_systemd_effect(operation,units=()):
    require((operation=="daemon-reload" and not units) or
            (operation=="stop" and tuple(units) in (
                tuple(u for u in PUBLISH_UNITS if u.endswith(".timer")),
                tuple(u for u in PUBLISH_UNITS if u.endswith(".service")))),
            "monitored_isolation_effect")
    subprocess.run(["/usr/bin/systemctl","--system",operation,*units],
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        timeout=45,check=True)

def _establish_systemd_isolation(authorize):
    """Only called by the separate signed isolate/cleanup handoff scope.

    No unit file replacement, no arbitrary commands, no unmask. Persistent
    masks are fsynced before manager reload/stop. An interruption leaves
    masks intact and requires fresh authorization for forward completion.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(authorize),
            "monitored_isolation_root")
    path=Path(_MASK_ROOT)
    require(path.resolve(strict=True)==path,"monitored_isolation_mask_path")
    for parent in (path,*path.parents):
        info=parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
                and not info.st_mode&0o022,"monitored_isolation_mask_directory")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(os.path.samestat(os.fstat(fd),path.lstat()),"monitored_isolation_mask_open")
        _persist_masks_at(fd,authorize=authorize)
        for operation,units in (("daemon-reload",()),
                ("stop",tuple(u for u in PUBLISH_UNITS if u.endswith(".timer"))),
                ("stop",tuple(u for u in PUBLISH_UNITS if u.endswith(".service")))):
            require(authorize() is True and os.path.samestat(os.fstat(fd),path.lstat()),
                    "monitored_isolation_effect_gate")
            _persistent_masks(_MASK_ROOT)
            _fixed_systemd_effect(operation,units)
        require(authorize() is True and verify_systemd_isolation() is True,
                "monitored_isolation_final")
        return True
    finally:
        os.close(fd)

@contextmanager
def host_operation_fence(external_check):
    """Fixed cooperative operation lock; order: operation, publication, journal.

    This cannot exclude arbitrary root or direct Docker clients. The reviewed
    caller must independently hold the external deployment/volume fence.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(external_check)
            and external_check() is True,"monitored_host_operation_external")
    with controller.publication_fence(OPERATION_FENCE,exclusive=True) as locked:
        def check():
            require(locked() is True and external_check() is True
                    and locked() is True,"monitored_host_operation_lost")
            return True
        check()
        yield check

def _verify_provision_permit(raw,sig,key,pin,expected,now):
    import operation_authorization as auth
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"monitored_provision_permit_size")
    m.trust.verify_signature(raw,sig,key,pin)
    data=m.v.parse(raw)
    require(exact_keys(expected,auth.CONTEXT)
            and exact_keys(data,("schema",*auth.CONTEXT,"issued_at","expires_at"))
            and data["schema"]==PROVISION_SCHEMA
            and all(data[k]==expected[k] for k in auth.CONTEXT),
            "monitored_provision_permit_binding")
    issued,expires=data["issued_at"],data["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,
            "monitored_provision_permit_time")
    return data

def _provision_initial_locks(state_dir,directory,raw,sig,key,operator_pin,expected,*,
                             provision_permit,review,observe_inventory,render,live_trust,
                             preprovisioned,fence_check,directory_check=m.verify_directories,
                             clock=lambda:int(time.time())):
    """Initial setup only. No running deployment repair or journal rotation."""
    import operation_authorization as auth
    review,expected=dict(review),copy.deepcopy(expected)
    require(os.geteuid()==0 and os.getegid()==0 and review["operator_pin"]==operator_pin
            and all(callable(x) for x in (observe_inventory,render,live_trust,preprovisioned,
                fence_check,directory_check,clock)),"monitored_provision_parameters")
    profile=m.verify(**review)
    m.install_context(profile,expected)
    provision_raw,provision_sig=provision_permit
    def signed():
        auth.verify(raw,sig,key,operator_pin,expected,clock())
        _verify_provision_permit(provision_raw,provision_sig,key,operator_pin,expected,clock())
    signed()
    require(fence_check() is True,"monitored_provision_external_fence")
    with txn.locked(state_dir) as journal:
        def authorized():
            signed()
            require(journal.read() is None and fence_check() is True
                    and m.verify(**review)==profile and directory_check() is True
                    and live_trust(copy.deepcopy(expected),profile) is True
                    and preprovisioned() is True,"monitored_provision_initial_only")
            original,monitored=render()
            require(m.verify_rendered(profile,original,monitored) is True,
                    "monitored_provision_render")
            report=m.verify_install_inventory(profile,(),*observe_inventory(()))
            require(report==dict(container_ids={},image_ids={},states={})
                    and journal.read() is None and fence_check() is True,
                    "monitored_provision_empty_inventory")
            signed()
            return True
        authorized()
        for name in (Path(OPERATION_FENCE).name,Path(controller.FENCE).name):
            require(_provision_publication_fence_at(directory,authorize=authorized,name=name) is True,
                    "monitored_provision_lock")
        authorized()
        return dict(locks_provisioned=True,installation_authorized=False,publication_authorized=False)

def provision_host_locks(raw,sig,key,operator_pin,expected,*,provision_permit,review,
                         observe_inventory,render,live_trust,preprovisioned,fence_check):
    """Reviewed initial host adapter; fixed directory and journal, no CLI."""
    require(os.geteuid()==0 and os.getegid()==0 and callable(fence_check)
            and fence_check() is True,"monitored_provision_host_root")
    fd=_open_host_pin_directory()
    try:
        return _provision_initial_locks(controller.STATE,fd,raw,sig,key,operator_pin,expected,
            provision_permit=provision_permit,review=review,observe_inventory=observe_inventory,
            render=render,live_trust=live_trust,preprovisioned=preprovisioned,fence_check=fence_check)
    finally:
        os.close(fd)

def install_host(raw,sig,key,operator_pin,expected,*,review,observe_inventory,render,create,
                 live_trust,preprovisioned,healthy,fence_check,resume=False):
    """Fixed monitored installation bridge; preprovisioned locks only.

    Hold both operation and publication locks throughout existing signed
    install execution. No automatic lock creation, timer enable or shell.
    """
    import monitored_install
    with _host_mutation_fence(fence_check) as check:
        def guard(callback):
            return _guard_host_callback(check,callback)
        return monitored_install.execute(controller.STATE,raw,sig,key,operator_pin,expected,
            review=review,observe_inventory=guard(observe_inventory),render=guard(render),
            create=guard(create),live_trust=guard(live_trust),preprovisioned=guard(preprovisioned),
            healthy=guard(healthy),directory_check=guard(m.verify_directories),resume=resume)

@contextmanager
def _host_mutation_fence(external_check):
    """One lock order for all fixed host adapters, never acquire in reverse.

    This is an in-process cooperative exclusion boundary. It does not
    survive process exit or replace persistent systemd isolation, nor does
    it deny Docker clients that ignore the external deployment fence.
    """
    with host_operation_fence(external_check) as operation_locked, \
         controller.publication_fence(exclusive=True) as publication_locked:
        def check():
            require(operation_locked() is True and publication_locked() is True,
                    "monitored_host_mutation_fence")
            return True
        check()
        yield check

def _guard_host_callback(check,callback):
    require(callable(callback),"monitored_host_callback")
    def guarded(*args,**kwargs):
        require(check() is True,"monitored_host_callback_before")
        result=callback(*args,**kwargs)
        require(check() is True,"monitored_host_callback_after")
        return result
    return guarded

def operation_host(raw,sig,key,operator_pin,expected,*,review,anchor,install_permit,
                   ids,observe_inventory,action,observe_boundary,live_trust,
                   fence_check,resume=False):
    """Fixed same-profile signed start/stop bridge, no CLI."""
    with _host_mutation_fence(fence_check) as check:
        def unblocked():
            require(check() is True and controller.require_publication_unblocked() is True
                    and check() is True,"monitored_operation_publication_blocked")
            return True
        unblocked()
        def guard(callback):
            return _guard_host_callback(unblocked,callback)
        return operations.execute(controller.STATE,raw,sig,key,operator_pin,expected,
            review=review,anchor=anchor,install_permit=install_permit,ids=ids,
            observe_inventory=guard(observe_inventory),action=guard(action),
            observe_boundary=guard(observe_boundary),live_trust=guard(live_trust),
            directory_check=guard(m.verify_directories),resume=resume)

def upgrade_host(raw,sig,key,operator_pin,expected,*,old_review,new_review,
                 compatibility_sha256,anchor,install_permit,observe_inventory,
                 render,action,switch,live_trust,healthy,no_writers,pair_capture,
                 pair_observe,fence_check,isolation_permit,resume=False):
    """Fixed monitored upgrade bridge; isolate before durable upgrade begins.

    The external writer fence must exclude noncooperating Docker/volume
    clients. Persistent isolation is independently required by handoff.
    Do not treat process-local locks as reboot-persistent suspension.
    """
    expected=copy.deepcopy(expected)
    permit_raw,permit_sig=isolation_permit
    with _host_mutation_fence(fence_check) as check:
        def guard(callback):
            return _guard_host_callback(check,callback)
        def signed():
            require(check() is True,"monitored_preupgrade_fence")
            _verify_preupgrade_isolation_permit(permit_raw,permit_sig,key,operator_pin,
                                                expected,int(time.time()))
            return True
        signed()
        def isolation():
            require(signed() is True and _verify_host_publication_isolation() is True
                    and signed() is True,"monitored_preupgrade_isolation")
            return True
        def before_begin(initial_gate):
            def authorized():
                require(signed() is True and initial_gate() is True and signed() is True,
                        "monitored_preupgrade_initial_gate")
                return True
            fd=_open_host_pin_directory()
            try:
                require(_persist_publication_inhibitor_at(fd,authorize=authorized) is True,
                        "monitored_preupgrade_inhibitor")
                require(_establish_systemd_isolation(authorized) is True,
                        "monitored_preupgrade_systemd")
                return isolation()
            finally:
                os.close(fd)
        return upgrade.execute(controller.STATE,raw,sig,key,operator_pin,expected,
            old_review=old_review,new_review=new_review,
            compatibility_sha256=compatibility_sha256,anchor=anchor,
            install_permit=install_permit,observe_inventory=guard(observe_inventory),
            render=guard(render),action=guard(action),switch=guard(switch),
            live_trust=guard(live_trust),healthy=guard(healthy),
            no_writers=guard(no_writers),pair_capture=guard(pair_capture),
            pair_observe=guard(pair_observe),directory_check=guard(m.verify_directories),
            resume=resume,before_begin=before_begin,isolation_check=isolation)

def activate_host(raw,sig,*,old_review,new_review,compatibility_sha256,expected,
                  activation_id,anchor,install_permit,upgrade_permit,operator_key,
                  ids,review_report_sha256,observe_inventory,live_check,fence_check):
    """Fixed observation-only activation, not permission to change pins."""
    with _host_mutation_fence(fence_check) as check:
        def isolated():
            require(check() is True and _verify_host_publication_isolation() is True
                    and check() is True,"monitored_activation_isolation_lost")
            return True
        isolated()
        def guard(callback):
            return _guard_host_callback(isolated,callback)
        return activate(controller.STATE,raw,sig,old_review=old_review,new_review=new_review,
            compatibility_sha256=compatibility_sha256,expected=expected,
            activation_id=activation_id,anchor=anchor,install_permit=install_permit,
            upgrade_permit=upgrade_permit,operator_key=operator_key,ids=ids,
            review_report_sha256=review_report_sha256,observe_inventory=guard(observe_inventory),
            live_check=guard(live_check),directory_check=guard(m.verify_directories))

def _verify_publication_inhibitor_at(directory):
    """Verify a canonical empty root marker; malformed markers still block readers."""
    _trusted_root_directory(directory)
    name=Path(controller.INHIBITOR).name
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    try:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0
                and stat.S_IMODE(s.st_mode)==0o400 and s.st_nlink==1 and s.st_size==0
                and os.path.samestat(s,os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "monitored_publication_inhibitor_file")
        return True
    finally:
        os.close(fd)

def _persist_publication_inhibitor_at(directory,*,authorize):
    """Create only under signed scope and exclusive publication fence.

    Empty file creation is itself the deny state. If fsync is interrupted,
    leave the visible marker in place and re-fsync it on authorized replay.
    Never unlink, truncate or repair an unexpected existing marker.
    """
    require(os.geteuid()==0 and os.getegid()==0 and callable(authorize),
            "monitored_publication_inhibitor_root")
    _trusted_root_directory(directory)
    name=Path(controller.INHIBITOR).name
    require(authorize() is True,"monitored_publication_inhibitor_authority")
    try:
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o400,dir_fd=directory)
    except FileExistsError:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    try:
        require(_verify_publication_inhibitor_at(directory) is True
                and os.path.samestat(os.fstat(fd),os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "monitored_publication_inhibitor_identity")
        os.fsync(fd)
        os.fsync(directory)
        require(authorize() is True and _verify_publication_inhibitor_at(directory) is True
                and os.path.samestat(os.fstat(fd),os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "monitored_publication_inhibitor_changed")
        return True
    finally:
        os.close(fd)

PREUPGRADE_ISOLATION_SCHEMA="chezhi.monitored.preupgrade-isolation.v1"

def _verify_preupgrade_isolation_permit(raw,sig,key,pin,expected,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=8192,"monitored_preupgrade_permit_size")
    m.trust.verify_signature(raw,sig,key,pin)
    permit=m.v.parse(raw)
    require(exact_keys(expected,driver.CONTEXT)
            and exact_keys(permit,("schema",*driver.CONTEXT,"issued_at","expires_at"))
            and permit["schema"]==PREUPGRADE_ISOLATION_SCHEMA
            and all(permit[k]==expected[k] for k in driver.CONTEXT),
            "monitored_preupgrade_permit_binding")
    issued,expires=permit["issued_at"],permit["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,
            "monitored_preupgrade_permit_expiry")
    return permit

def _verify_host_publication_isolation():
    fd=_open_host_pin_directory()
    try:
        require(_verify_publication_inhibitor_at(fd) is True
                and verify_systemd_isolation() is True
                and _verify_publication_inhibitor_at(fd) is True,
                "monitored_host_publication_isolation")
        return True
    finally:
        os.close(fd)

RESTORE_PUBLICATION_SCHEMA="chezhi.monitored.restore-publication.v1"
_UNIT_INSTALL_ROOT="/usr/local/lib/systemd/system"
_RESTORE_PROPERTIES=("Id","LoadState","UnitFileState","ActiveState","SubState",
                     "NeedDaemonReload","Job","FragmentPath","DropInPaths")

def _reviewed_unit_digests(profile):
    files=m.v.parse(profile.release_raw)["files"]
    result={u:files["migration/linux/systemd/"+u] for u in PUBLISH_UNITS}
    require(all(m.nonzero(HEX,x) for x in result.values()),"monitored_restore_unit_digests")
    return result

def _verify_restore_permit(raw,sig,key,pin,context,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"monitored_restore_permit_size")
    m.trust.verify_signature(raw,sig,key,pin)
    data=m.v.parse(raw)
    fields=(*HANDOFF_FIELDS,"units_sha256")
    require(exact_keys(context,fields)
            and exact_keys(data,("schema",*fields,"issued_at","expires_at"))
            and data["schema"]==RESTORE_PUBLICATION_SCHEMA
            and all(data[k]==context[k] for k in fields),"monitored_restore_permit_binding")
    issued,expires=data["issued_at"],data["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,"monitored_restore_permit_time")
    return data

def _verify_installed_units(root,digests):
    require(exact_keys(digests,PUBLISH_UNITS),"monitored_restore_unit_set")
    path=Path(root)
    require(path.resolve(strict=True)==path,"monitored_restore_unit_path")
    for parent in (path,*path.parents):
        s=parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
                and not s.st_mode&0o022,"monitored_restore_unit_directory")
    for unit in PUBLISH_UNITS:
        target=path/unit
        raw=m.trust.read_regular(target,65536)
        s=target.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0
                and stat.S_IMODE(s.st_mode)==0o644 and s.st_nlink==1
                and m.trust.sha(raw)==digests[unit],"monitored_restore_unit_bytes")
    return True

def _restore_unit_show(unit):
    require(unit in PUBLISH_UNITS,"monitored_restore_unit_name")
    result=subprocess.run(["/usr/bin/systemctl","--system","show","--all",
        "--property="+",".join(_RESTORE_PROPERTIES),"--",unit],
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=10,check=True)
    require(len(result.stdout)<=4096,"monitored_restore_show_size")
    return result.stdout.decode("utf-8")

def _verify_restored_unit(unit,raw):
    require(unit in PUBLISH_UNITS and isinstance(raw,str) and len(raw)<=4096,
            "monitored_restore_show")
    data={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        require(sep=="=" and key in _RESTORE_PROPERTIES and key not in data,
                "monitored_restore_show_properties")
        data[key]=value
    require(exact_keys(data,_RESTORE_PROPERTIES) and data["Id"]==unit
            and data["LoadState"]=="loaded"
            and data["FragmentPath"]==str(Path(_UNIT_INSTALL_ROOT)/unit)
            and data["DropInPaths"]=="" and data["NeedDaemonReload"]=="no"
            and data["Job"] in ("","0")
            and data["UnitFileState"] in ("static","disabled","enabled")
            and data["ActiveState"]=="inactive" and data["SubState"]=="dead",
            "monitored_restore_unit_not_reviewed_or_inactive")
    return True

def _remove_masks_at(directory,*,authorize):
    """Forward-only unmask of exact root masks. Inhibitor stays in place."""
    _trusted_root_directory(directory)
    require(os.geteuid()==0 and os.getegid()==0 and authorize() is True,
            "monitored_restore_mask_authority")
    before={u:_mask_state_at(directory,u) for u in PUBLISH_UNITS}
    # Services first. Timers remain masked as long as possible.
    for unit in sorted(PUBLISH_UNITS,key=lambda u:u.endswith(".timer")):
        require(authorize() is True and _mask_state_at(directory,unit)==before[unit],
                "monitored_restore_mask_changed")
        if before[unit] is not None:
            os.unlink(unit,dir_fd=directory)
        os.fsync(directory)
        require(_mask_state_at(directory,unit) is None,"monitored_restore_mask_present")
    require(authorize() is True and all(_mask_state_at(directory,u) is None for u in PUBLISH_UNITS),
            "monitored_restore_masks_final")
    return True

def _restore_systemd_units(digests,authorize):
    """Restore loaded reviewed units, not enable or start timers."""
    path=Path(_MASK_ROOT)
    require(path.resolve(strict=True)==path,"monitored_restore_mask_path")
    for parent in (path,*path.parents):
        s=parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0
                and not s.st_mode&0o022,"monitored_restore_mask_directory")
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        def gate():
            require(authorize() is True and os.path.samestat(os.fstat(fd),path.lstat())
                    and _verify_installed_units(_UNIT_INSTALL_ROOT,digests) is True,
                    "monitored_restore_units_gate")
            return True
        gate()
        _remove_masks_at(fd,authorize=gate)
        gate()
        _fixed_systemd_effect("daemon-reload")
        for _ in range(2):
            gate()
            require(all(_mask_state_at(fd,u) is None for u in PUBLISH_UNITS),
                    "monitored_restore_mask_reappeared")
            for unit in PUBLISH_UNITS:
                _verify_restored_unit(unit,_restore_unit_show(unit))
        return gate()
    finally:
        os.close(fd)

def _verify_restored_systemd(digests):
    for _ in range(2):
        require(_verify_installed_units(_UNIT_INSTALL_ROOT,digests) is True,
                "monitored_restore_installed_units")
        for unit in PUBLISH_UNITS:
            _verify_restored_unit(unit,_restore_unit_show(unit))
    return True

def _release_publication_inhibitor_at(directory,*,authorize):
    """Last effect only. No implicit recreation or retry after visible unlink."""
    _trusted_root_directory(directory)
    require(os.geteuid()==0 and os.getegid()==0 and authorize() is True
            and _verify_publication_inhibitor_at(directory) is True,
            "monitored_restore_release_authority")
    name=Path(controller.INHIBITOR).name
    s=os.stat(name,dir_fd=directory,follow_symlinks=False)
    require(authorize() is True and _verify_publication_inhibitor_at(directory) is True
            and os.path.samestat(s,os.stat(name,dir_fd=directory,follow_symlinks=False)),
            "monitored_restore_inhibitor_changed")
    os.unlink(name,dir_fd=directory)
    os.fsync(directory)
    try:
        os.stat(name,dir_fd=directory,follow_symlinks=False)
    except FileNotFoundError:
        return True
    require(False,"monitored_restore_inhibitor_present")

def restore_publication_host(raw,sig,*,old_review,new_review,compatibility_sha256,
                             expected,activation_id,anchor,install_permit,upgrade_permit,
                             operator_key,ids,review_report_sha256,restore_permit,
                             observe_inventory,live_check,fence_check):
    """Separately authorized release after completed handoff, no CLI.

    Fixed host locations; marker remains until all unit and live gates pass.
    Durable prepared/committed receipt permits observation-only recovery
    of a visible unlink. No timer start, enable or rollback.
    """
    old_review,new_review=dict(old_review),dict(new_review)
    expected,ids=copy.deepcopy(expected),dict(ids)
    old,new,transition,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    require(exact_keys(expected,driver.CONTEXT) and m.nonzero(IDENTITY,activation_id)
            and callable(observe_inventory) and callable(live_check),"monitored_restore_parameters")
    digests=_reviewed_unit_digests(new)
    permit_raw,permit_sig=restore_permit
    with _host_mutation_fence(fence_check) as locked:
        fd=_open_host_pin_directory()
        try:
            with txn.locked(controller.STATE) as journal:
                current=journal.read()
                uid=expected["transaction_id"]
                record=txn.archive_record(journal.directory,uid)
                require(current is not None and record is not None
                        and record["phase"]=="committed" and record["operation"]=="upgrade",
                        "monitored_restore_activation_required")
                proposed=dict(schema=txn.SCHEMA,transaction_id=activation_id,
                    deployment_id=new.base["deployment_id"],manifest_sha256=new.manifest_sha256,
                    operation="activate_upgrade",phase="committed",previous_transaction_id=uid,
                    receipts=[dict(step="verify_active_release",evidence_sha256=txn.record_digest(
                        [record,activation_id,new.manifest_sha256,m.trust.sha(raw)]))])
                require(current==proposed,"monitored_restore_activation_binding")
                context,_,after=_handoff_context(old,new,expected,current,raw,ids)
                context["units_sha256"]=txn.record_digest(digests)
                def authorized(*,released=False):
                    require(locked() is True and (_inhibitor_absent_at(fd) if released
                            else _verify_publication_inhibitor_at(fd)) is True,
                            "monitored_restore_isolation")
                    _verify_restore_permit(permit_raw,permit_sig,operator_key,
                        old_review["operator_pin"],context,int(time.time()))
                    txn.require_backup_clear(journal.directory)
                    require(journal.read()==current and
                            upgrade.transition(old_review,new_review,compatibility_sha256)[:3]==(old,new,transition)
                            and m.verify_directories() is True and
                            (_restored_snapshots_valid(new) if released else snapshots_absent()) is True,
                            "monitored_restore_live_boundary")
                    data=verify_lineage(journal,current,record,raw,sig,old=old,new=new,transition=transition,
                        expected=expected,anchor=anchor,install_permit=install_permit,
                        upgrade_permit=upgrade_permit,operator_key=operator_key,
                        operator_pin=old_review["operator_pin"],review_key=new_review["key"],
                        review_pin=new_review["review_pin"],ids=ids,review_report_sha256=review_report_sha256)
                    report=m.verify_inventory(new,*observe_inventory())
                    require(report["lifecycle"]=="running" and report["container_ids"]==ids,
                            "monitored_restore_inventory")
                    candidate=upgrade.pin_candidate(old,new,expected["old_ids"],report,record)
                    require(live_check(copy.deepcopy(data),copy.deepcopy(candidate)) is True
                            and m.verify_inventory(new,*observe_inventory())==report
                            and journal.read()==current
                            and (_restored_snapshots_valid(new) if released else snapshots_absent()) is True
                            and controller.resources.node_id(controller.resources.NODE_FILE)==new.data["node_id"]
                            and _read_root_pin_at(fd,_PIN_NAMES[0])==after["runtime"]
                            and _read_root_pin_at(fd,_PIN_NAMES[1])==after["controller"]
                            and locked() is True and (_inhibitor_absent_at(fd) if released
                                else _verify_publication_inhibitor_at(fd)) is True,
                            "monitored_restore_live_changed")
                    _verify_restore_permit(permit_raw,permit_sig,operator_key,
                        old_review["operator_pin"],context,int(time.time()))
                    return True
                def release_gate(*,released=False):
                    require(authorized(released=released) is True
                            and _verify_restored_systemd(digests) is True
                            and authorized(released=released) is True,"monitored_restore_release_gate")
                    return True
                receipt=_restore_with_receipt(journal.directory,fd,context,
                    permit_raw=permit_raw,permit_sig=permit_sig,operator_key=operator_key,
                    operator_pin=old_review["operator_pin"],authorized=authorized,
                    restore_units=lambda:_restore_systemd_units(digests,authorized),
                    release_gate=release_gate)
                require(locked() is True and controller.require_publication_unblocked() is True,
                        "monitored_restore_final")
                return dict(activation_id=activation_id,manifest_sha256=new.manifest_sha256,
                            publication_authorized=True,timers_started=False,
                            restore_receipt_sha256=txn.record_digest(receipt))
        finally:
            os.close(fd)

RESTORE_RECEIPT_SCHEMA="chezhi.monitored.publication-restore-receipt.v1"

def _inhibitor_absent_at(directory):
    try:
        os.stat(Path(controller.INHIBITOR).name,dir_fd=directory,follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False

def _restored_snapshots_valid(profile):
    """On observed replay, allow absent or exact target-identity snapshots."""
    identity=dict(node_id=profile.data["node_id"],deployment_id=profile.base["deployment_id"],
                  manifest_sha256=profile.manifest_sha256)
    for path,name,schema in _snapshot_specs():
        fd=_snapshot_directory(path)
        try:
            _old_snapshot_at(fd,name,schema,identity)
        finally:
            os.close(fd)
    return True

def _restore_receipt_name(context):
    require(m.nonzero(IDENTITY,context["activation_id"]),"monitored_restore_receipt_activation")
    return "publication-restore-"+context["activation_id"]+".json"

def _read_restore_receipt(directory,context,key,pin):
    name=_restore_receipt_name(context)
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        s=os.fstat(fd)
        require(txn.private_regular(s) and s.st_gid==0 and 0<s.st_size<=16384,
                "monitored_restore_receipt_file")
        raw=os.read(fd,16385)
        after=os.fstat(fd)
        require(len(raw)==s.st_size==after.st_size and s.st_mtime_ns==after.st_mtime_ns
                and s.st_ctime_ns==after.st_ctime_ns
                and os.path.samestat(after,os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "monitored_restore_receipt_changed")
    finally:
        os.close(fd)
    data=m.v.parse(raw)
    require(exact_keys(data,("schema","context","phase","permit_hex","signature_hex"))
            and data["schema"]==RESTORE_RECEIPT_SCHEMA and data["context"]==context
            and data["phase"] in ("prepared","committed"),"monitored_restore_receipt_binding")
    try:
        permit=bytes.fromhex(data["permit_hex"])
        signature=bytes.fromhex(data["signature_hex"])
    except (TypeError,ValueError):
        require(False,"monitored_restore_receipt_encoding")
    require(permit.hex()==data["permit_hex"] and signature.hex()==data["signature_hex"],
            "monitored_restore_receipt_encoding")
    # Historical signature is evidence, not current authority. Replay still
    # calls the independently supplied current, short-lived restore gate.
    historical=m.v.parse(permit)
    require(isinstance(historical,dict),"monitored_restore_receipt_permit")
    _verify_restore_permit(permit,signature,key,pin,context,historical.get("issued_at"))
    return data

def _restore_with_receipt(journal_directory,pin_directory,context,*,permit_raw,permit_sig,
                          operator_key,operator_pin,authorized,restore_units,release_gate):
    """Under both host locks and the journal lock; never infer permission.

    Prepared must be durable BEFORE unlink. A visible unlink with prepared
    receipt is observation-only replay; no unmask or deletion is reissued.
    A committed receipt plus present inhibitor is an unexpected new hold.
    """
    name=_restore_receipt_name(context)
    def read():
        return _read_restore_receipt(journal_directory,context,operator_key,operator_pin)
    def persist(record):
        txn.save_private_json(journal_directory,record,name)
        require(read()==record,"monitored_restore_receipt_persist")
    receipt=read()
    absent=_inhibitor_absent_at(pin_directory)
    if absent:
        require(receipt is not None,"monitored_restore_missing_receipt")
        require(release_gate(released=True) is True,"monitored_restore_observed_release")
        # Re-fsync the observed absence before confirming the receipt.
        os.fsync(pin_directory)
        require(release_gate(released=True) is True,"monitored_restore_observed_release")
    else:
        require(receipt is None or receipt["phase"]=="prepared",
                "monitored_restore_committed_but_blocked")
        require(authorized() is True and restore_units() is True
                and release_gate() is True,"monitored_restore_prepare")
        if receipt is None:
            receipt=dict(schema=RESTORE_RECEIPT_SCHEMA,context=copy.deepcopy(context),
                         phase="prepared",permit_hex=permit_raw.hex(),signature_hex=permit_sig.hex())
        # Re-fsync even on replay of a visible prepared record.
        persist(receipt)
        def gate():
            require(read()==receipt and release_gate() is True,
                    "monitored_restore_prepared_gate")
            return True
        require(_release_publication_inhibitor_at(pin_directory,authorize=gate) is True,
                "monitored_restore_release")
        require(release_gate(released=True) is True,"monitored_restore_observed_release")
    final=dict(receipt,phase="committed")
    require(read()==receipt and release_gate(released=True) is True,
            "monitored_restore_receipt_commit_gate")
    persist(final)
    return final

TIMER_RESTORE_SCHEMA="chezhi.monitored.resume-timers.v1"
_TIMER_UNITS=tuple(u for u in PUBLISH_UNITS if u.endswith(".timer"))

def _verified_activation_receipt(journal,activation,raw,sig,*,old,new,transition,
                                 expected,anchor,install_permit,upgrade_permit,
                                 operator_key,operator_pin,review_key,review_pin,ids,
                                 review_report_sha256,activation_id):
    """Historical activation and committed publication receipt, never a permit."""
    require(activation["operation"]=="activate_upgrade" and activation["phase"]=="committed"
            and activation["transaction_id"]==activation_id,
            "monitored_post_activation_anchor")
    record=txn.archive_record(journal.directory,expected["transaction_id"])
    require(record is not None,"monitored_post_activation_upgrade_missing")
    verify_lineage(journal,activation,record,raw,sig,old=old,new=new,transition=transition,
        expected=expected,anchor=anchor,install_permit=install_permit,upgrade_permit=upgrade_permit,
        operator_key=operator_key,operator_pin=operator_pin,review_key=review_key,review_pin=review_pin,
        ids=ids,review_report_sha256=review_report_sha256)
    context,_,_=_handoff_context(old,new,expected,activation,raw,ids)
    context["units_sha256"]=txn.record_digest(_reviewed_unit_digests(new))
    receipt=_read_restore_receipt(journal.directory,context,operator_key,operator_pin)
    require(receipt is not None and receipt["phase"]=="committed","monitored_post_restore_receipt")
    return context,receipt

def _verify_timer_permit(raw,sig,key,pin,context,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=4096,"monitored_timer_permit_size")
    m.trust.verify_signature(raw,sig,key,pin)
    data=m.v.parse(raw)
    fields=(*HANDOFF_FIELDS,"units_sha256","restore_receipt_sha256")
    require(exact_keys(context,fields) and exact_keys(data,("schema",*fields,"issued_at","expires_at"))
            and data["schema"]==TIMER_RESTORE_SCHEMA
            and all(data[k]==context[k] for k in fields),"monitored_timer_permit_binding")
    issued,expires=data["issued_at"],data["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0<issued<=now<expires<2**63 and expires-issued<=900,"monitored_timer_permit_time")
    return data

def _timer_state(unit,raw):
    require(unit in PUBLISH_UNITS and isinstance(raw,str) and len(raw)<=4096,
            "monitored_timer_show")
    data={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        require(sep=="=" and key in _RESTORE_PROPERTIES and key not in data,"monitored_timer_properties")
        data[key]=value
    require(exact_keys(data,_RESTORE_PROPERTIES) and data["Id"]==unit
            and data["LoadState"]=="loaded" and data["NeedDaemonReload"]=="no"
            and data["FragmentPath"]==str(Path(_UNIT_INSTALL_ROOT)/unit)
            and data["DropInPaths"]=="","monitored_timer_loaded_configuration")
    if unit in _TIMER_UNITS:
        require(data["UnitFileState"] in ("enabled","disabled") and data["Job"] in ("","0")
                and (data["ActiveState"],data["SubState"]) in (("inactive","dead"),
                    ("active","waiting"),("active","running"),("active","elapsed")),
                "monitored_timer_state")
        return data["UnitFileState"],data["ActiveState"]
    require(data["UnitFileState"]=="static","monitored_timer_service_state")
    state=(data["ActiveState"],data["SubState"])
    if state==("inactive","dead") and data["Job"] in ("","0"):
        return None
    # An immediately triggered Type=oneshot service can be starting or
    # finishing when StartUnit(timer) returns. Observe these finite
    # transitions without treating them as completion. Failed, killed,
    # masked, unexpected persistent active states are not accepted.
    require(state in (("inactive","dead"),("activating","start-pre"),
                      ("activating","start"),("activating","start-post"),
                      ("deactivating","stop"),("deactivating","stop-sigterm"),
                      ("deactivating","stop-post"),("deactivating","final-sigterm"))
            and (data["Job"] in ("","0") or
                 (data["Job"].isascii() and data["Job"].isdigit())),
            "monitored_timer_service_state")
    return "settling"

def _timer_effect(operation,unit):
    require(operation in ("enable","start") and unit in _TIMER_UNITS,"monitored_timer_effect_scope")
    subprocess.run(["/usr/bin/systemctl","--system",operation,"--",unit],
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"},
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        timeout=45,check=True)

def _resume_timers(digests,*,authorize,show=_restore_unit_show,effect=_timer_effect):
    """Forward observable enable/start. No stop, disable or repeated effects."""
    def snapshot():
        require(authorize() is True and _verify_installed_units(_UNIT_INSTALL_ROOT,digests) is True,
                "monitored_timer_live_gate")
        deadline=time.monotonic()+35
        while True:
            result={}
            settling=False
            for unit in PUBLISH_UNITS:
                state=_timer_state(unit,show(unit))
                if unit in _TIMER_UNITS:
                    result[unit]=state
                elif state=="settling":
                    settling=True
            require(authorize() is True and _verify_installed_units(_UNIT_INSTALL_ROOT,digests) is True,
                    "monitored_timer_live_changed")
            if not settling:
                return result
            require(time.monotonic()<deadline,"monitored_timer_service_settle_timeout")
            time.sleep(.2)
    for unit in _TIMER_UNITS:
        before=snapshot()
        if before[unit][0]=="disabled":
            require(snapshot()==before,"monitored_timer_enable_changed")
            effect("enable",unit)
            require(snapshot()[unit][0]=="enabled","monitored_timer_enable_unconfirmed")
    for unit in _TIMER_UNITS:
        before=snapshot()
        require(all(s[0]=="enabled" for s in before.values()),"monitored_timer_not_enabled")
        if before[unit][1]=="inactive":
            require(snapshot()==before,"monitored_timer_start_changed")
            effect("start",unit)
            require(snapshot()[unit]==("enabled","active"),"monitored_timer_start_unconfirmed")
    require(snapshot()==dict.fromkeys(_TIMER_UNITS,("enabled","active")),
            "monitored_timer_final")
    return True

def _require_publication_reader_group():
    """systemd 255 resolves numeric Group= through NSS before exec."""
    gid=controller.resources.READER_GROUP
    try:
        entry=grp.getgrgid(gid)
    except KeyError:
        require(False,"monitored_timer_reader_group_missing")
    require(entry.gr_gid==gid and bool(entry.gr_name),"monitored_timer_reader_group_identity")
    return True

def resume_publication_timers_host(raw,sig,*,old_review,new_review,compatibility_sha256,
                                  expected,activation_id,anchor,install_permit,upgrade_permit,
                                  operator_key,ids,review_report_sha256,timer_permit,
                                  observe_inventory,live_check,fence_check):
    """Root-only timer resume after committed restoration; no publication lock.

    Operation and journal locks exclude reviewed mutations. Publishers must
    remain free to take their shared lock when timers trigger immediately.
    """
    expected,ids=copy.deepcopy(expected),dict(ids)
    old_review,new_review=dict(old_review),dict(new_review)
    old,new,transition,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    digests=_reviewed_unit_digests(new)
    permit_raw,permit_sig=timer_permit
    with host_operation_fence(fence_check) as locked:
        with txn.locked(controller.STATE) as journal:
            activation=journal.read()
            require(activation is not None,"monitored_timer_activation_missing")
            def evidence():
                return _verified_activation_receipt(journal,activation,raw,sig,old=old,new=new,
                    transition=transition,expected=expected,anchor=anchor,install_permit=install_permit,
                    upgrade_permit=upgrade_permit,operator_key=operator_key,operator_pin=old_review["operator_pin"],
                    review_key=new_review["key"],review_pin=new_review["review_pin"],ids=ids,
                    review_report_sha256=review_report_sha256,activation_id=activation_id)
            context,receipt=evidence()
            timer_context=dict(context,restore_receipt_sha256=txn.record_digest(receipt))
            def authorized():
                _verify_timer_permit(permit_raw,permit_sig,operator_key,old_review["operator_pin"],
                                    timer_context,int(time.time()))
                require(_require_publication_reader_group() is True,"monitored_timer_reader_group")
                txn.require_backup_clear(journal.directory)
                require(locked() is True and controller.require_publication_unblocked() is True
                        and journal.read()==activation and evidence()==(context,receipt)
                        and upgrade.transition(old_review,new_review,compatibility_sha256)[:3]==(old,new,transition)
                        and m.verify_directories() is True and _restored_snapshots_valid(new) is True,
                        "monitored_timer_boundary")
                report=m.verify_inventory(new,*observe_inventory())
                require(report["lifecycle"]=="running" and report["container_ids"]==ids
                        and live_check(copy.deepcopy(expected),new) is True
                        and m.verify_inventory(new,*observe_inventory())==report
                        and verify_publisher_pins(new,ids,node_file=controller.resources.NODE_FILE,
                            controller_file=controller.BINDING,runtime_file=runtime.PIN) is True
                        and locked() is True and controller.require_publication_unblocked() is True,
                        "monitored_timer_live_inventory")
                _verify_timer_permit(permit_raw,permit_sig,operator_key,old_review["operator_pin"],
                                    timer_context,int(time.time()))
                return True
            require(_resume_timers(digests,authorize=authorized) is True,"monitored_timer_resume")
            return dict(activation_id=activation_id,manifest_sha256=new.manifest_sha256,
                        timers_enabled=True,timers_started=True,live_publication_verified=False)

def activated_operation_host(raw,sig,key,operator_pin,expected,*,old_review,new_review,
                             compatibility_sha256,upgrade_expected,activation_id,anchor,
                             install_permit,upgrade_permit,activation_proof,ids,
                             review_report_sha256,observe_inventory,action,observe_boundary,
                             live_trust,fence_check,resume=False):
    """Signed post-activation start/stop with exact original lineage and receipt."""
    old_review,new_review=dict(old_review),dict(new_review)
    expected,upgrade_expected,ids=copy.deepcopy(expected),copy.deepcopy(upgrade_expected),dict(ids)
    old,new,transition,_=upgrade.transition(old_review,new_review,compatibility_sha256)
    require(operator_pin==old_review["operator_pin"] and
            expected["database_sha256"]==upgrade_expected["database_sha256"] and
            expected["host_sha256"]==upgrade_expected["host_sha256"],"monitored_post_operation_context")
    proof_raw,proof_sig=activation_proof
    with _host_mutation_fence(fence_check) as locked:
        def check():
            require(locked() is True and controller.require_publication_unblocked() is True
                    and verify_publisher_pins(new,ids,node_file=controller.resources.NODE_FILE,
                        controller_file=controller.BINDING,runtime_file=runtime.PIN) is True
                    and locked() is True,"monitored_post_operation_pins")
            return True
        def history(journal,record):
            require(check() is True,"monitored_post_operation_history")
            _verified_activation_receipt(journal,record,proof_raw,proof_sig,old=old,new=new,
                transition=transition,expected=upgrade_expected,anchor=anchor,install_permit=install_permit,
                upgrade_permit=upgrade_permit,operator_key=key,operator_pin=operator_pin,
                review_key=new_review["key"],review_pin=new_review["review_pin"],ids=ids,
                review_report_sha256=review_report_sha256,activation_id=activation_id)
            return check()
        def guard(callback):
            return _guard_host_callback(check,callback)
        return operations.execute(controller.STATE,raw,sig,key,operator_pin,expected,
            review=new_review,anchor=anchor,install_permit=install_permit,ids=ids,
            observe_inventory=guard(observe_inventory),action=guard(action),
            observe_boundary=guard(observe_boundary),live_trust=guard(live_trust),
            directory_check=guard(m.verify_directories),activation_check=history,resume=resume)
