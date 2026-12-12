"""Real systemd test fixture on a disposable GitHub-hosted Linux VM only.

Bind-mount the actual root-owned fixture journal and pins at fixed host paths.
Install exact signed candidate bytes; never replace existing units or files.
No production provisioning, reboot, external ingress or arbitrary unit names.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import re
import time

import cloud_controller_publish as ctl
import cloud_runtime_publish as runtime
import monitored_activation as a
import monitored_manifest as m
from compose_plan import require

_ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}
_ETC=Path("/etc/chezhi")
_VAR=Path("/var/lib/chezhi")
_OPT=Path("/opt/chezhi")
_UNIT=Path(a._UNIT_INSTALL_ROOT)
_MASK=Path(a._MASK_ROOT)
_TIMERS=a._TIMER_UNITS

def _command(*args,timeout=30):
    result=subprocess.run(list(map(str,args)),env=_ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=timeout)
    require(len(result.stdout)<=16384,"hosted_systemd_output")
    return result.stdout.decode("utf-8").strip()

def _systemctl(*args,timeout=45):
    return _command("/usr/bin/systemctl","--system",*args,timeout=timeout)

def _absent(path):
    return not os.path.lexists(path)

def _mkdir(path,mode,owned):
    require(_absent(path),"hosted_systemd_existing_path")
    path.mkdir(mode=mode)
    owned.append(path)
    path.chmod(mode)
    require(path.resolve(strict=True)==path and path.stat().st_uid==path.stat().st_gid==0,
            "hosted_systemd_directory_custody")

def _verify_directory_custody(path):
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
            and not info.st_mode&0o022 and path.resolve(strict=True)==path,
            "hosted_systemd_unit_directory")

def _write(path,data,mode,owned):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    owned.append(path)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:
            stream.write(data)
            stream.flush()
        os.fchmod(fd,mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)

def _unit_paths():
    # Refuse any existing loadable fragment or drop-in, including enable links.
    roots=("/etc/systemd/system","/run/systemd/system","/usr/local/lib/systemd/system",
           "/usr/lib/systemd/system","/lib/systemd/system")
    for parent in roots:
        for unit in a.PUBLISH_UNITS:
            yield Path(parent)/unit
            yield Path(parent)/(unit+".d")
            yield Path(parent)/"timers.target.wants"/unit

@contextmanager
def hosted_systemd(root,review,profile,journal,pins):
    """The caller has already established GitHub-hosted disposable scope.

    No path is selected by a permit. Bind mounts preserve actual inode and
    root custody; service PrivateTmp must not hide fixed host destinations.
    """
    root,pins,journal=map(Path,(root,pins,journal))
    require(os.geteuid()==os.getegid()==0 and os.environ.get("SUDO_UID","").isdigit()
            and root.is_absolute() and root.resolve()==root and root.name.startswith("chezhi-l2-real.")
            and root.stat().st_uid==int(os.environ["SUDO_UID"])
            and stat.S_IMODE(root.stat().st_mode)==0o700
            and pins==root/"monitored-publication" and journal==root/"monitored-install-controller"
            and Path("/proc/1/comm").read_text().strip()=="systemd",
            "hosted_systemd_fixture_scope")
    require(all(_absent(p) for p in (_ETC,_VAR,_OPT)) and all(_absent(p) for p in _unit_paths()),
            "hosted_systemd_preexisting_state")
    require(all(_systemctl("show","--property=LoadState","--value","--",u)=="not-found"
                for u in a.PUBLISH_UNITS),"hosted_systemd_preexisting_manager_state")
    owned_dirs=[]
    owned_files=[]
    mounted=[]
    staged_units=[]
    source_files=[]
    manager_touched=False
    try:
        _mkdir(_ETC,0o700,owned_dirs)
        _mkdir(_VAR,0o700,owned_dirs)
        _mkdir(_VAR/"controller",0o700,owned_dirs)
        _mkdir(_OPT,0o755,owned_dirs)
        _mkdir(_OPT/"controller",0o755,owned_dirs)
        _mkdir(_OPT/"termux",0o755,owned_dirs)
        # A fresh Ubuntu runner may lack BOTH systemd and system below
        # /usr/local/lib. Only create these two fixed components; never
        # use recursive mkdir through an unverified existing directory.
        require(_UNIT==Path("/usr/local/lib/systemd/system"),"hosted_systemd_unit_fixed_path")
        for parent in reversed(_UNIT.parent.parent.parents):
            _verify_directory_custody(parent)
        _verify_directory_custody(_UNIT.parent.parent)
        for path in (_UNIT.parent,_UNIT):
            if _absent(path):
                _mkdir(path,0o755,owned_dirs)
            _verify_directory_custody(path)
        print("U3_REAL_SYSTEMD_FIXED_UNIT_DIRECTORY_CUSTODY PASS",flush=True)
        # New fixture-owned names only, not an installer API.
        _write(pins/Path(ctl.resources.NODE_FILE).name,
               (profile.data["node_id"]+"\n").encode("ascii"),0o444,source_files)
        _write(pins/Path(a.OPERATION_FENCE).name,b"",0o400,source_files)
        for source,target in ((pins,_ETC),(journal,_VAR/"controller")):
            _command("/usr/bin/mount","--bind",source,target)
            mounted.append(target)
            require(os.path.samestat(source.stat(),target.stat()),"hosted_systemd_mount_identity")
        index=m.v.parse(profile.release_raw)
        for name,digest in index["files"].items():
            if name.startswith("migration/linux/") and name.endswith(".py") and name.count("/")==2:
                dest=_OPT/"controller"/Path(name).name
            elif name=="migration/termux/paired-transfer.py":
                dest=_OPT/"termux"/Path(name).name
            elif name.startswith("migration/linux/systemd/") and Path(name).name in a.PUBLISH_UNITS:
                dest=_UNIT/Path(name).name
            else:
                continue
            data=m.trust.read_regular(Path(review["root"])/name,1<<20)
            require(m.trust.sha(data)==digest,"hosted_systemd_signed_file")
            _write(dest,data,0o644,owned_files)
            if dest.parent==_UNIT:
                staged_units.append(dest)
        require(set(x.name for x in staged_units)==set(a.PUBLISH_UNITS)
                and a._verify_installed_units(str(_UNIT),a._reviewed_unit_digests(profile)),
                "hosted_systemd_signed_units")
        manager_touched=True
        _systemctl("daemon-reload")
        for unit in a.PUBLISH_UNITS:
            a._verify_restored_unit(unit,a._restore_unit_show(unit))
        print("U3_REAL_SYSTEMD_SIGNED_UNIT_INSTALL_AND_LOAD PASS",flush=True)
        def fence():
            require(os.path.samestat(pins.stat(),_ETC.stat())
                    and os.path.samestat(journal.stat(),(_VAR/"controller").stat())
                    and os.geteuid()==os.getegid()==0,"hosted_systemd_fixture_fence")
            return True
        def drain_timers():
            # Fixture cleanup only; production start/stop is not authorized here.
            _systemctl("stop",*_TIMERS)
            _systemctl("stop",*(u for u in a.PUBLISH_UNITS if u.endswith(".service")))
        yield fence,drain_timers
    except Exception:
        if manager_touched:
            _diagnose_units()
        raise
    finally:
        # Never silently erase an unexpected mask or override. All fixed
        # paths were proven absent before creation on this disposable VM.
        if manager_touched:
            _systemctl("stop",*_TIMERS)
            _systemctl("stop",*(u for u in a.PUBLISH_UNITS if u.endswith(".service")))
            for unit in a.PUBLISH_UNITS:
                path=_MASK/unit
                if os.path.lexists(path):
                    s=path.lstat()
                    require(stat.S_ISLNK(s.st_mode) and s.st_uid==s.st_gid==0
                            and os.readlink(path)=="/dev/null","hosted_systemd_cleanup_mask")
                    path.unlink()
            _systemctl("daemon-reload")
            _systemctl("disable",*_TIMERS)
        for path in reversed(owned_files):
            path.unlink()
        if manager_touched:
            _systemctl("daemon-reload")
        for target in reversed(mounted):
            _command("/usr/bin/umount",target)
        for path in reversed(source_files):
            path.unlink()
        for path in reversed(owned_dirs):
            path.rmdir()

def verify_timer_publication(profile):
    """Wait for real timer-driven output, including journal-lock contention.

    Do not invoke either publisher manually. A first controller snapshot can
    be busy while the resume path owns the journal lock; require the actual
    next observation of committed activation and five running pinned roles.
    """
    deadline=time.monotonic()+85
    node=profile.data["node_id"]
    expected=profile.manifest_sha256
    while time.monotonic()<deadline:
        try:
            c=json.loads(Path(ctl.DIRECTORY,ctl.NAME).read_text())
            r=json.loads(Path(runtime.DIRECTORY,runtime.NAME).read_text())
        except (FileNotFoundError,ValueError):
            time.sleep(.5)
            continue
        if (c.get("node_id")==r.get("node_id")==node
                and c.get("manifest_sha256")==r.get("manifest_sha256")==expected
                and c.get("state")=="recorded" and c.get("lifecycle")=="activation_recorded"
                and set(r.get("roles",{}))==set(runtime.ROLES)
                and all(x.get("state")=="running" for x in r["roles"].values())
                and r["roles"]["postgres"]["health"]=="healthy"):
            for unit in _TIMERS:
                require(a._timer_state(unit,a._restore_unit_show(unit))==("enabled","active"),
                        "hosted_systemd_timer_state")
            for unit in (x for x in a.PUBLISH_UNITS if x.endswith(".service")):
                result=_systemctl("show","--property=Result,ExecMainStatus,ExecMainExitTimestampMonotonic",
                                  "--",unit)
                props=dict(line.split("=",1) for line in result.splitlines())
                require(props.get("Result")=="success" and props.get("ExecMainStatus")=="0"
                        and props.get("ExecMainExitTimestampMonotonic","").isdigit()
                        and int(props["ExecMainExitTimestampMonotonic"])>0,
                        "hosted_systemd_real_service_result")
            print("U3_REAL_SYSTEMD_BOTH_TIMER_DRIVEN_PUBLISHERS_NEW_ACTIVATION PASS",flush=True)
            return
        time.sleep(.5)
    # Only fixed manager properties enter diagnostics, never journal or keys.
    for unit in a.PUBLISH_UNITS:
        print(a._restore_unit_show(unit),flush=True)
    require(False,"hosted_systemd_timer_publication_timeout")

def _diagnose_units():
    """Report fixed unit properties before fixture cleanup changes them.

    Never dump environment, command-line arguments, journal payloads or
    secrets. Only recognized Python exception codes are retained.
    """
    properties=("Id","LoadState","UnitFileState","ActiveState","SubState",
                "NeedDaemonReload","Job","FragmentPath","DropInPaths",
                "Result","ExecMainCode","ExecMainStatus")
    for unit in a.PUBLISH_UNITS:
        try:
            values=_systemctl("show","--all","--property="+",".join(properties),"--",unit)
            for line in values.splitlines():
                key,sep,value=line.partition("=")
                if sep=="=" and key in properties:
                    # Paths and job IDs here are only fixed manager metadata;
                    # redact unknown values rather than echo arbitrary text.
                    if key in ("FragmentPath","DropInPaths"):
                        value="empty" if not value else ("reviewed" if key=="FragmentPath"
                            and value==str(_UNIT/unit) else "unexpected")
                    elif not re.fullmatch(r"[a-zA-Z0-9_. -]{0,160}",value):
                        value="unexpected"
                    print("U3_SYSTEMD_DIAG "+unit+" "+key+"="+value,file=sys.stderr,flush=True)
            if unit.endswith(".service"):
                result=subprocess.run(["/usr/bin/journalctl","--boot","--unit="+unit,
                    "--no-pager","--output=cat","--lines=40"],env=_ENV,
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                    timeout=10,check=False)
                if len(result.stdout)<=32768:
                    for line in result.stdout.decode(errors="replace").splitlines():
                        match=re.fullmatch(r"(?:compose_plan\\.Hold: ([a-z0-9_]+)|"
                            r"(PermissionError|FileNotFoundError|OSError): \\[Errno ([0-9]+)\\].*|"
                            r"ModuleNotFoundError: No module named '([a-zA-Z0-9_.]+)')",line)
                        if match:
                            print("U3_SYSTEMD_DIAG "+unit+" python_error="+
                                  " ".join(x for x in match.groups() if x),file=sys.stderr,flush=True)
        except (OSError,ValueError,subprocess.SubprocessError):
            print("U3_SYSTEMD_DIAG "+unit+" unavailable",file=sys.stderr,flush=True)
