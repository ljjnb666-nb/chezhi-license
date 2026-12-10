#!/usr/bin/env python3
"""Private non-overwriting initial secret bundle. No production deployment CLI."""
import hashlib
import json
import os
import re
import secrets
import stat

from compose_plan import Hold, require, exact_keys, unique_object, IDENTITY, HEX
from deployment_txn import locked, private_regular, save_private_json, match

STATE="bootstrap.json"
STAGING=".prepared-secrets"
FINAL="secrets"
SCHEMA="chezhi.bootstrap.secrets.v1"
SIZES={"pg-password":64,"runtime-password":64,"owner-password":48,"csrf-key":65,"active":32}


def read_state(directory):
    try:
        fd=os.open(STATE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as stream:
        require(private_regular(os.fstat(stream.fileno())),"bootstrap_state_permissions")
        raw=stream.read(8193)
    require(len(raw)<=8192,"bootstrap_state_size")
    try:
        record=json.loads(raw,object_pairs_hook=unique_object)
    except (ValueError,UnicodeError,RecursionError):
        raise Hold("bootstrap_state_invalid") from None
    require(exact_keys(record,("schema","deployment_id","phase","bundle_sha256"))
            and record["schema"]==SCHEMA and match(IDENTITY,record["deployment_id"])
            and record["phase"] in ("pending","prepared","committed"),"bootstrap_state_contract")
    require(record["bundle_sha256"] is None if record["phase"]=="pending" else
            match(HEX,record["bundle_sha256"]),"bootstrap_state_digest")
    return record


def verify_bundle(directory,name):
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    try:
        st=os.fstat(fd)
        require(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,"bootstrap_bundle_permissions")
        require(set(os.listdir(fd))==set(SIZES),"bootstrap_bundle_inventory")
        h=hashlib.sha256()
        for key,size in sorted(SIZES.items()):
            child=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            with os.fdopen(child,"rb") as stream:
                before=os.fstat(stream.fileno())
                require(private_regular(before) and before.st_size==size,"bootstrap_secret_permissions")
                raw=stream.read(size+1)
                after=os.fstat(stream.fileno())
                require(len(raw)==size and before.st_mtime_ns==after.st_mtime_ns
                        and before.st_ctime_ns==after.st_ctime_ns
                        and os.path.samestat(after,os.stat(key,dir_fd=fd,follow_symlinks=False)),
                        "bootstrap_secret_changed")
            if key=="csrf-key":
                require(re.fullmatch(rb"[0-9a-f]{64}\n",raw),"bootstrap_secret_format")
            elif key!="active":
                require(re.fullmatch(rb"[0-9a-f]+",raw),"bootstrap_secret_format")
            else:
                require(raw!=bytes(32),"bootstrap_secret_format")
            h.update(key.encode()+b"\0"+raw)
        require(set(os.listdir(fd))==set(SIZES)
                and os.path.samestat(st,os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "bootstrap_bundle_changed")
        return h.hexdigest()
    finally:
        os.close(fd)


def create_staging(directory):
    os.mkdir(STAGING,0o700,dir_fd=directory)
    fd=os.open(STAGING,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    try:
        values={"pg-password":secrets.token_hex(32).encode(),"runtime-password":secrets.token_hex(32).encode(),
                "owner-password":secrets.token_hex(24).encode(),"csrf-key":secrets.token_hex(32).encode()+b"\n",
                "active":secrets.token_bytes(32)}
        for name,data in values.items():
            child=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
            with os.fdopen(child,"wb") as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory)


def prepare(path,deployment_id,*,allow_new=False):
    """Caller provisions dedicated mode-0700 directory and authorizes fresh creation.
    Pending without durable prepared digest holds; no regeneration on resume.
    Cooperating callers must share the lock; privileged external writers are excluded.
    """
    require(match(IDENTITY,deployment_id),"bootstrap_deployment_id")
    with locked(path) as journal:
        fd=journal.directory
        record=read_state(fd)
        names=set(os.listdir(fd))
        if record is None:
            require(allow_new is True and names=={"transaction.lock"},"bootstrap_fresh_authorization_or_inventory")
            record={"schema":SCHEMA,"deployment_id":deployment_id,"phase":"pending","bundle_sha256":None}
            save_private_json(fd,record,STATE)
            create_staging(fd)
            record=dict(record,phase="prepared",bundle_sha256=verify_bundle(fd,STAGING))
            save_private_json(fd,record,STATE)
            names=set(os.listdir(fd))
        require(record["deployment_id"]==deployment_id,"bootstrap_identity_changed")
        require(record["phase"]!="pending","bootstrap_uncertain_partial")
        base={"transaction.lock",STATE}
        if record["phase"]=="prepared":
            require(names in (base|{STAGING},base|{FINAL}),"bootstrap_prepared_inventory")
            source=STAGING if STAGING in names else FINAL
            require(verify_bundle(fd,source)==record["bundle_sha256"],"bootstrap_digest_mismatch")
            if source==STAGING:
                require(FINAL not in os.listdir(fd),"bootstrap_destination_exists")
                os.rename(STAGING,FINAL,src_dir_fd=fd,dst_dir_fd=fd)
            os.fsync(fd)
            require(verify_bundle(fd,FINAL)==record["bundle_sha256"],"bootstrap_digest_mismatch")
            record=dict(record,phase="committed")
            save_private_json(fd,record,STATE)
        require(set(os.listdir(fd))==base|{FINAL},"bootstrap_final_inventory")
        require(verify_bundle(fd,FINAL)==record["bundle_sha256"],"bootstrap_digest_mismatch")
        return {"state":"committed","deployment_authorized":False,"production_ready":False}
