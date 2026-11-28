"""Hosted-only filesystem failure rehearsal for the existing staging guard.
Uses disposable tmpfs and synthetic executables, not an Android installer.
"""
import errno
import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.environ.get("GITHUB_REPOSITORY")=="ljjnb666-nb/chezhi-license"
    mount=Path(sys.argv[1]).resolve(strict=True)
    assert mount.parent==Path(os.environ["RUNNER_TEMP"]).resolve()
    assert subprocess.check_output(["findmnt","-n","-o","FSTYPE","--mountpoint",str(mount)],text=True).strip()=="tmpfs"
    assert 0 < shutil.disk_usage(mount).total <= 4*1024*1024
    with tempfile.TemporaryDirectory(dir=mount,prefix="fixture-") as name:
        home=Path(name)
        root=home/".chezhi-license-staging"
        root.mkdir(mode=0o700)
        (root/"initialized").write_text("loopback-staging-v1\n")
        mock=home/"mock"
        mock.mkdir(mode=0o700)
        for command in ("initdb","pg_ctl","psql","pg_dump","pg_restore"):
            path=mock/command
            path.write_text('#!/bin/sh\nprintf "%s\\n" fixture-db-called >> "$HOME/db-called"\nexit 0\n')
            path.chmod(0o700)
        source=Path(__file__).with_name("staging.sh").read_text()
        lines=source.splitlines()
        # Remove exactly the two device-only guards in a private fixture copy.
        matched=[i for i,line in enumerate(lines) if line.startswith('[ "$(uname -m)" = aarch64 ]') or line.startswith('case "$HOME" in /data/data/com.termux/files/home')]
        assert len(matched)==2
        for i in matched:
            lines[i]=":"
        script=home/"staging-fixture.sh"
        script.write_text("\n".join(lines)+"\n")
        env=dict(os.environ,HOME=str(home),PATH=str(mock)+":"+os.environ["PATH"])
        active=root/"chezhi-server"
        digest=root/"binary-sha256"
        marker=home/"db-called"
        old=b'#!/bin/sh\nprintf "%s\\n" old-fixture\n'
        new=b'#!/bin/sh\nprintf "%s\\n" new-fixture\n'
        def checksum(data):
            return hashlib.sha256(data).hexdigest()
        oldsha,newsha=checksum(old),checksum(new)
        def durable_write(path,data,mode=0o600):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
            with os.fdopen(fd,"wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
        def replace(path,data,mode=0o600):
            candidate=path.with_name(path.name+".next")
            durable_write(candidate,data,mode)
            os.replace(candidate,path)
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        durable_write(active,old,0o700)
        durable_write(digest,(oldsha+"\n").encode())
        def pair_ok(data,sha):
            assert active.read_bytes()==data and digest.read_text()==sha+"\n"
        def check_start(ok,expected=None):
            marker.unlink(missing_ok=True)
            result=subprocess.run(["bash",str(script),"run"],env=env,capture_output=True,text=True,timeout=8)
            if ok:
                assert result.returncode==0 and marker.exists() and expected in result.stdout
            else:
                assert result.returncode!=0 and "Binary changed." in result.stderr
                assert not marker.exists(), "DB called before integrity guard"
        check_start(True,"old-fixture")
        # Real kernel ENOSPC on a deliberately limited tmpfs. No large
        # allocation on the runner disk, no phone or production path.
        partial=root/"partial"
        try:
            with partial.open("xb") as out:
                for _ in range(8):
                    out.write(b"x"*(1024*1024))
                    out.flush()
                    os.fsync(out.fileno())
        except OSError as exc:
            assert exc.errno==errno.ENOSPC,exc.errno
        else:
            raise AssertionError("expected real ENOSPC")
        pair_ok(old,oldsha)
        partial.unlink()
        check_start(True,"old-fixture")
        print("M8_REAL_ENOSPC_OLD_PAIR_PRESERVED_PASS",flush=True)
        # Child blocks after a durable partial stage; parent SIGKILLs only
        # the child it owns. Verify the old active pair survived.
        def kill_at(code,*args):
            with subprocess.Popen([sys.executable,"-u","-c",code,*map(str,args)],stdout=subprocess.PIPE,text=True) as p:
                try:
                    assert p.stdout.readline().strip()=="BARRIER"
                    p.kill()
                    assert p.wait(timeout=5)==-signal.SIGKILL
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)
        kill_at("import os,sys,time; f=open(sys.argv[1],'xb'); f.write(b'partial'); f.flush(); os.fsync(f.fileno()); print('BARRIER',flush=True); time.sleep(60)",partial)
        assert partial.read_bytes()==b"partial"
        pair_ok(old,oldsha)
        partial.unlink()
        check_start(True,"old-fixture")
        print("M8_REAL_SIGKILL_DURING_STAGE_PASS",flush=True)
        # A second crash occurs after the binary rename but before the
        # digest rename. This is not an atomic two-file transaction.
        durable_write(root/"old-binary",old,0o700)
        durable_write(root/"old-sha",(oldsha+"\n").encode())
        staged=root/"new-binary"
        durable_write(staged,new,0o700)
        kill_at("import os,sys,time; os.replace(sys.argv[1],sys.argv[2]); fd=os.open(sys.argv[3],os.O_DIRECTORY); os.fsync(fd); os.close(fd); print('BARRIER',flush=True); time.sleep(60)",staged,active,root)
        pair_ok(new,oldsha)
        check_start(False)
        # Explicit rollback from the preserved old bytes, not auto-repair.
        replace(active,(root/"old-binary").read_bytes(),0o700)
        replace(digest,(root/"old-sha").read_bytes())
        pair_ok(old,oldsha)
        check_start(True,"old-fixture")
        # Inverse mismatch is also fail-closed.
        replace(digest,(newsha+"\n").encode())
        check_start(False)
        replace(digest,(oldsha+"\n").encode())
        check_start(True,"old-fixture")
        print("M8_TWO_FILE_CRASH_GUARD_AND_EXPLICIT_ROLLBACK_PASS",flush=True)
        print("M8_FS_FAILURE_FIXTURE_PASS Linux tmpfs and synthetic binary only",flush=True)

if __name__=="__main__":
    main()
