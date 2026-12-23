#!/usr/bin/env python3
"""Private non-overwriting initial secret bundle. No production deployment CLI."""
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess

from compose_plan import Hold, require, exact_keys, unique_object, IDENTITY, HEX
from deployment_txn import locked, private_regular, save_private_json, match
import bootstrap_tls

STATE="bootstrap.json"
STAGING=".prepared-secrets"
FINAL="secrets"
SCHEMA="chezhi.bootstrap.secrets.v4"
SIZES={"cluster-admin-password":64,"pg-password":64,"runtime-password":64,"owner-password":48,"csrf-key":65,"active":32,"signing-key":65}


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
        names=set(SIZES)|set(bootstrap_tls.NAMES)
        require(set(os.listdir(fd))==names,"bootstrap_bundle_inventory")
        h=hashlib.sha256()
        tls={}
        for key in sorted(names):
            size=SIZES.get(key,bootstrap_tls.MAX_BYTES)
            child=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            with os.fdopen(child,"rb") as stream:
                before=os.fstat(stream.fileno())
                require(private_regular(before) and (before.st_size==size if key in SIZES
                        else 0<before.st_size<=size),"bootstrap_secret_permissions")
                raw=stream.read(size+1)
                after=os.fstat(stream.fileno())
                require(len(raw)==before.st_size==after.st_size and before.st_mtime_ns==after.st_mtime_ns
                        and before.st_ctime_ns==after.st_ctime_ns
                        and os.path.samestat(after,os.stat(key,dir_fd=fd,follow_symlinks=False)),
                        "bootstrap_secret_changed")
            if key in bootstrap_tls.NAMES:
                tls[key]=raw
            elif key in ("csrf-key","signing-key"):
                require(re.fullmatch(rb"[0-9a-f]{64}\n",raw),"bootstrap_secret_format")
            elif key!="active":
                require(re.fullmatch(rb"[0-9a-f]+",raw),"bootstrap_secret_format")
            else:
                require(raw!=bytes(32),"bootstrap_secret_format")
            h.update(key.encode()+b"\0"+len(raw).to_bytes(4,"big")+raw)
        bootstrap_tls.verify(tls)
        require(set(os.listdir(fd))==names
                and os.path.samestat(st,os.stat(name,dir_fd=directory,follow_symlinks=False)),
                "bootstrap_bundle_changed")
        return h.hexdigest()
    finally:
        os.close(fd)


def create_staging(directory):
    os.mkdir(STAGING,0o700,dir_fd=directory)
    fd=os.open(STAGING,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
    try:
        values={"cluster-admin-password":secrets.token_hex(32).encode(),
                "pg-password":secrets.token_hex(32).encode(),"runtime-password":secrets.token_hex(32).encode(),
                "owner-password":secrets.token_hex(24).encode(),"csrf-key":secrets.token_hex(32).encode()+b"\n",
                "active":secrets.token_bytes(32), "signing-key":secrets.token_hex(32).encode()+b"\n"}
        values.update(bootstrap_tls.generate())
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


def signing_public_from_seed(raw):
    """Derive the public key from the existing Go seed format without logging it."""
    require(isinstance(raw,bytes) and re.fullmatch(rb"[0-9a-f]{64}\n",raw),
            "bootstrap_signing_seed_format")
    seed=bytes.fromhex(raw[:-1].decode("ascii"))
    require(seed!=bytes(32),"bootstrap_signing_seed_zero")
    # RFC 8410 PKCS#8 Ed25519 seed and SubjectPublicKeyInfo DER.
    private=bytes.fromhex("302e020100300506032b657004220420")+seed
    try:
        result=subprocess.run(["/usr/bin/openssl","pkey","-inform","DER","-pubout","-outform","DER"],
                              input=private,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},timeout=10,check=True)
    except (OSError,subprocess.SubprocessError):
        raise Hold("bootstrap_signing_derivation") from None
    public=result.stdout
    require(len(public)==44 and public.startswith(bytes.fromhex("302a300506032b6570032100"))
            and public[12:]!=bytes(32),"bootstrap_signing_public_format")
    return public[12:].hex()


def signing_public(path,deployment_id):
    """Only the committed exact bundle may supply a public signing identity."""
    require(match(IDENTITY,deployment_id),"bootstrap_deployment_id")
    with locked(path) as journal:
        fd=journal.directory
        record=read_state(fd)
        require(record is not None and record["phase"]=="committed"
                and record["deployment_id"]==deployment_id,"bootstrap_signing_uncommitted")
        require(set(os.listdir(fd))=={"transaction.lock",STATE,FINAL},"bootstrap_final_inventory")
        require(verify_bundle(fd,FINAL)==record["bundle_sha256"],"bootstrap_digest_mismatch")
        directory=os.open(FINAL,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
        try:
            child=os.open("signing-key",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
            with os.fdopen(child,"rb") as stream:
                before=os.fstat(stream.fileno())
                require(private_regular(before) and before.st_size==65,"bootstrap_secret_permissions")
                raw=stream.read(66)
                after=os.fstat(stream.fileno())
                require(len(raw)==65 and before.st_mtime_ns==after.st_mtime_ns
                        and before.st_ctime_ns==after.st_ctime_ns
                        and os.path.samestat(after,os.stat("signing-key",dir_fd=directory,follow_symlinks=False)),
                        "bootstrap_secret_changed")
            public=signing_public_from_seed(raw)
        finally:
            os.close(directory)
        require(verify_bundle(fd,FINAL)==record["bundle_sha256"],"bootstrap_digest_mismatch")
        return public
