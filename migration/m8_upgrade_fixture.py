"""Hosted disposable M8 upgrade rehearsal; never run against phone/production.
The same DB, TLS trust, signing policy and cards survive binary replacement.
No schema migration after initialization by the old binary.
"""
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit, urlunsplit

from server_acceptance import Client, instance, port, run
from v2_acceptance import device, prepare, post, verify

def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.environ.get("GITHUB_REPOSITORY") == "ljjnb666-nb/chezhi-license"
    assert len(sys.argv) == 3
    old, new = (Path(s).resolve(strict=True) for s in sys.argv[1:])
    base = urlsplit(os.environ["CHEZHI_TEST_DATABASE_URL"])
    assert base.hostname == "127.0.0.1" and base.path == "/chezhi"
    container = os.environ["CHEZHI_TEST_POSTGRES_CONTAINER"]
    suffix = secrets.token_hex(6)
    database, role = "chezhi_m8_" + suffix, "chezhi_m8_role_" + suffix
    password = secrets.token_hex(32)
    owner = "owner-" + secrets.token_hex(24)
    def pg(cmd, *args, **kw):
        return run(["docker","exec","-i",container,cmd,"-U",base.username,*args], **kw)
    def sql(statement=None, db=database, stdin=None):
        args = ["-d",db,"-qAt","-v","ON_ERROR_STOP=1"]
        if statement is not None:
            args += ["-c",statement]
        return pg("psql",*args,input=stdin,capture_output=True).stdout.strip()
    def address(user=None):
        netloc = base.netloc if user is None else f"{role}:{password}@{base.netloc.rsplit('@',1)[1]}"
        return urlunsplit(base._replace(netloc=netloc,path="/"+database))
    def cli(binary, env, *args, ok=True):
        result = subprocess.run([str(binary),*args],env=env,capture_output=True,text=True,timeout=20)
        assert (result.returncode==0)==ok, ("CLI unexpected result",args[0])
        return result.stdout
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    assert digest(old) != digest(new), "versions must differ"
    pg("createdb",database)
    try:
        sql(f"CREATE ROLE {role} LOGIN PASSWORD '{password}'", db="chezhi")
        with tempfile.TemporaryDirectory(prefix="m8-upgrade-") as temp:
            root=Path(temp)
            root.chmod(0o700)
            active=root/"active"
            staged=root/"staged"
            oldhash,newhash=digest(old),digest(new)
            def stage(source, expected):
                assert not staged.exists() and not staged.is_symlink()
                with staged.open("xb") as out, source.open("rb") as src:
                    shutil.copyfileobj(src,out)
                    out.flush()
                    os.fsync(out.fileno())
                staged.chmod(0o700)
                if digest(staged)!=expected:
                    staged.unlink()
                    raise ValueError("staged digest mismatch")
            def replace(source, expected, previous):
                assert digest(active)==previous
                stage(source,expected)
                os.replace(staged,active)
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                assert digest(active)==expected
            stage(old,oldhash)
            os.replace(staged,active)
            cert,key=root/"tls-cert",root/"tls-key"
            run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                 "-keyout",str(key),"-out",str(cert),"-subj","/CN=127.0.0.1",
                 "-addext","subjectAltName=IP:127.0.0.1"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            secret,owner_file,signer=root/"csrf",root/"owner",root/"signing"
            for target,value in [(secret,secrets.token_hex(32)),(owner_file,owner)]:
                target.write_text(value)
                target.chmod(0o600)
            mig=dict(os.environ,CHEZHI_DATABASE_URL=address())
            runtime=dict(os.environ,CHEZHI_DATABASE_URL=address(role))
            cli(active,mig,"db-init")
            grants=Path(__file__).with_name("postgres_runtime_grants.sql").read_text().replace("chezhi_runtime",role)
            sql(stdin=grants)
            cli(active,mig,"db-set-mode",database,"server")
            cli(active,dict(mig,CHEZHI_OWNER_PASSWORD_FILE=str(owner_file)),"db-owner-init")
            owner_file.unlink()
            public=cli(active,mig,"license-key-generate",str(signer)).strip().split()[-1]
            cli(active,mig,"db-set-signing-key",database,"none",public)
            def policy():
                return sql("SELECT deployment,public_key FROM chezhi_signing_policy").split("|")
            scope,db_public=policy()
            assert db_public==public
            def check(binary):
                cli(binary,mig,"db-check","--migrator")
                cli(binary,runtime,"db-check","--runtime")
            check(active)
            # Prove the candidate reads the old schema without db-init.
            check(new)
            service,diagnostic=port(),port()
            host=f"127.0.0.1:{service}"
            env=dict(runtime,CHEZHI_MODE="server",CHEZHI_PUBLIC_ORIGIN="https://"+host,
                     CHEZHI_LISTEN=host,CHEZHI_DIAGNOSTICS=f"127.0.0.1:{diagnostic}",
                     CHEZHI_CSRF_KEY_FILE=str(secret),CHEZHI_TLS_CERT=str(cert),
                     CHEZHI_TLS_KEY=str(key),CHEZHI_SIGNING_KEY_FILE=str(signer),
                     CHEZHI_LICENSE_PER_MINUTE="120",CHEZHI_LICENSE_GLOBAL_PER_MINUTE="240")
            client=Client(service,host,ssl.create_default_context(cafile=str(cert)))
            diag=Client(diagnostic,f"127.0.0.1:{diagnostic}")
            dev,point=device(root,"device")
            def auth(card,action):
                data=post(client,action,prepare(client,scope,action,card,dev,point))
                verify(root,data,scope,point,card,public)
                return data
            def snapshot():
                return tuple(sql(f"SELECT to_jsonb(t)::text FROM {table} t ORDER BY {order}")
                    for table,order in [("chezhi_cards","id"),("chezhi_orders","ref"),
                                        ("chezhi_secure_bindings","card_id"),
                                        ("chezhi_signing_policy","singleton")])
            with instance(str(active),env,diag):
                cookie=client.login("admin",owner)
                card=client.issue(cookie,"m8-old-card")
                assert card
                original=auth(card,"activate")
                pending=prepare(client,scope,"renew",card,dev,point)
                # A simultaneous second process on the occupied service
                # port cannot acquire the listener. The old process remains.
                cli(active,dict(env,CHEZHI_DIAGNOSTICS=f"127.0.0.1:{port()}"),ok=False)
                assert diag.request("/readyz")[0]==200
            original_state=snapshot()
            print("M8_UPGRADE_OLD_READY_AND_PORT_CONFLICT_PASS",flush=True)
            # Failed staged digest must not touch the active file or DB.
            try:
                replace(new,"0"*64,oldhash)
            except ValueError:
                pass
            else:
                raise AssertionError("bad digest accepted")
            assert digest(active)==oldhash and snapshot()==original_state
            # Interrupted staging: staged bytes are not active.
            stage(new,newhash)
            assert digest(active)==oldhash and snapshot()==original_state
            staged.unlink()
            print("M8_UPGRADE_DIGEST_AND_INTERRUPTED_STAGE_PASS",flush=True)
            replace(new,newhash,oldhash)
            check(active)
            # A bad TLS startup is rejected; no business mutation.
            cli(active,dict(env,CHEZHI_TLS_KEY=str(root/"missing")),ok=False)
            assert snapshot()==original_state
            with instance(str(active),env,diag):
                cookie=client.login("admin",owner)
                cross=post(client,"renew",pending)
                verify(root,cross,scope,point,card,public)
                assert cross["revision"]==original["revision"]
                assert cross["license_expires_at"]==original["license_expires_at"]
                assert auth(card,"validate")["revision"]==original["revision"]
                assert snapshot()==original_state
                newcard=client.issue(cookie,"m8-new-card")
                assert newcard
                newcredential=auth(newcard,"activate")
            upgraded_state=snapshot()
            assert upgraded_state!=original_state
            assert policy()==[scope,public]
            print("M8_UPGRADE_NEW_WRITES_AND_CROSS_VERSION_PROOF_PASS",flush=True)
            # Roll back the binary only, never roll the live data backwards.
            replace(old,oldhash,newhash)
            check(active)
            with instance(str(active),env,diag):
                assert client.login("admin",owner)
                assert auth(card,"renew")["revision"]==original["revision"]
                restored=auth(newcard,"validate")
                assert restored["revision"]==newcredential["revision"]
                assert restored["license_expires_at"]==newcredential["license_expires_at"]
                assert snapshot()==upgraded_state
            assert policy()==[scope,public]
            print("M8_UPGRADE_ROLLBACK_PRESERVED_NEW_WRITES_PASS",flush=True)
            print("M8_UPGRADE_FIXTURE_PASS Linux PG18 only; no device install",flush=True)
    finally:
        pg("dropdb","--force",database)
        sql(f"DROP ROLE IF EXISTS {role}",db="chezhi")

if __name__=="__main__":
    main()
