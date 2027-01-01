"""Synthetic release state checks for the hosted-only monitored five-role fixture."""
import json
import os
from pathlib import Path
import stat
import tempfile
from http.cookies import SimpleCookie

from compose_plan import require
from host_probe_fixture import relay_exchange
from monitored_manifest import RELEASE_ROOT, verify_release_directories
from private_admin_fixture import token


def fixed_directories(mode):
    require(mode in ("readonly","drafts"),"monitored_release_fixture_mode")
    root=Path(RELEASE_ROOT)
    paths=[(root.parent,"0:0","0755"),(root,"0:0","0755"),(root/"inputs","65532:65532","0700")]
    if mode=="drafts":
        paths.append((root/"drafts","65532:65532","0700"))
    return paths


def release_files():
    root=Path(RELEASE_ROOT)
    return root/"inputs"/"stable.envelope.json",root/"drafts"/"stable-draft-00000000000000000001.json"


def verify_release_mount_flags(origin, mode, run, read_mountinfo):
    # Inspect the real origin namespace. Docker --volumes-from can override
    # access flags, so a helper inheriting mounts is not equivalent evidence.
    def pid():
        value=run(["container","inspect","--format","{{.State.Pid}}",origin])
        require(value.isascii() and value.isdecimal() and int(value)>1,"monitored_release_fixture_origin_pid")
        return value

    before=pid()
    rows=read_mountinfo(before).decode("ascii").splitlines()
    require(pid()==before,"monitored_release_fixture_origin_replaced")
    expected={"/release-inputs":"ro"}
    if mode=="drafts":
        expected["/release-drafts"]="rw"
    actual={}
    for row in rows:
        fields=row.split()
        if len(fields)>=6 and fields[4] in ("/release-inputs","/release-drafts"):
            target=fields[4]
            require(target not in actual,"monitored_release_fixture_duplicate_mount")
            flags=set(fields[5].split(",")) & {"ro","rw"}
            require(len(flags)==1,"monitored_release_fixture_invalid_mount_flags")
            actual[target]=flags.pop()
    require(actual==expected,"monitored_release_fixture_kernel_mount_flags")


def verify_workspace(root, profile, ids, env, *, create=False, expect_draft=True):
    require(verify_release_directories(profile),"monitored_release_fixture_fixed_paths")
    mode=profile.data["release_storage"]
    class Probe:
        pass
    probe=Probe()
    probe.env=env
    identity=tuple(str(root/"private-client-fixture"/("fixture-other."+suffix)) for suffix in ("pem","key"))
    def request(path,**kwargs):
        return relay_exchange(probe,str(root/"probe-admin-ca"),profile.base["hosts"]["admin"],path,
                              container=ids["admin-gateway"],identity=identity,**kwargs)
    status,_,page=request("/login")
    require(status==200,"monitored_release_fixture_login")
    password=(root/"bootstrap/secrets/owner-password").read_text().strip()
    status,headers,_=request("/login",fields=dict(username="admin",password=password,login_csrf=token(page,"login_csrf")))
    cookies=SimpleCookie()
    for raw in headers.get_all("Set-Cookie") or ():
        cookies.load(raw)
    require(status==303 and "__Host-chezhi_admin" in cookies,"monitored_release_fixture_session")
    session=cookies["__Host-chezhi_admin"]
    cookie=session.key+"="+session.value
    url="/?view=client-releases"
    status,_,body=request(url,cookie=cookie)
    require(status==200 and 'data-source-status="no_verified_catalog"' in body
            and 'data-source-status="source_pending"' in body,"monitored_release_fixture_signed_input_view")
    require(('value="save"' in body)==(mode=="drafts") and 'value="review"' not in body,
            "monitored_release_fixture_visible_capability")
    if create:
        if mode=="readonly":
            account_status,_,account=request("/?view=account",cookie=cookie)
            require(account_status==200,"monitored_release_fixture_account")
            csrf=token(account,"logout_csrf")
        else:
            csrf=token(body,"csrf")
        status,headers,_=request(url,cookie=cookie,fields=dict(
            action="save",csrf=csrf,channel="stable",revision="0",
            current_password=password,version="1.2.3",commit="a"*40,policy="normal"))
        if mode=="readonly":
            require(status==503,"monitored_release_fixture_readonly_save")
        else:
            require(status==303 and headers.get("Location")==url,"monitored_release_fixture_draft_save")
            status,_,body=request(url,cookie=cookie)
            require(status==200,"monitored_release_fixture_draft_get")
    require(("已保留 1 个修订" in body)==(mode=="drafts" and expect_draft),
            "monitored_release_fixture_visible_history")


def capture(mode):
    captured={}
    for path in release_files()[:(2 if mode=="drafts" else 1)]:
        info=path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==65532
                and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and 0<info.st_size<=65536,
                "monitored_release_fixture_file_custody")
        captured[path]=path.read_bytes()
    if mode=="drafts":
        draft=json.loads(captured[release_files()[1]])
        require(draft["Revision"]==1 and draft["Version"]=="1.2.3" and draft["Actor"]=="admin",
                "monitored_release_fixture_draft_contents")
    return captured


def verify_rebuild_restore(root,profile,ids,env,captured):
    mode=profile.data["release_storage"]
    require(capture(mode)==captured,"monitored_release_fixture_rebuild_preservation")
    verify_workspace(root,profile,ids,env)
    if mode=="drafts":
        path=release_files()[1]
        # Simulate loss of this one synthetic revision, keeping the backup in
        # the root fixture process, then restore without replacing any file.
        path.unlink()
        try:
            verify_workspace(root,profile,ids,env,expect_draft=False)
        finally:
            with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
                staged.write(captured[path])
                staged.flush()
                os.fchown(staged.fileno(),65532,65532)
                os.fsync(staged.fileno())
                os.link(staged.name,path)
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        require(capture(mode)==captured,"monitored_release_fixture_restore_contents")
        verify_workspace(root,profile,ids,env)
        print("U3_REAL_RELEASE_DRAFTS_RESTORE_HISTORY PASS",flush=True)
    print("U3_REAL_RELEASE_"+mode.upper()+"_UPGRADE_MOUNTS_AND_PERSISTENCE PASS",flush=True)
