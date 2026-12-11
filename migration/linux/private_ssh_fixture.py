"""GitHub-hosted-only disposable loopback sshd and forced-command acceptance.

Called inside the already isolated real V12/mTLS/Unix fixture. No changes to
the system SSH service, its configuration, authorized keys or public ports.
"""
import grp
import http.client
import ssl
import os
from pathlib import Path
import pwd
import secrets
import socket
import subprocess
import time

from compose_plan import require
from host_probe_fixture import relay_exchange

SSHD = "/usr/sbin/sshd"
SSH = "/usr/bin/ssh"
USER = "chezhi_l4_fixture"
GROUP = "chezhi_l4_fixture"
REJECT = b"private admin transport unavailable"


def root(*args, timeout=15):
    return subprocess.run(["/usr/bin/sudo", "-n", *map(str, args)],
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout).stdout


def absent(lookup, value):
    try:
        lookup(value)
    except KeyError:
        return True
    return False


def verify_ssh_transport(f, ca, host, identity, bindir, binary, uid, gid):
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "private_ssh_hosted_only")
    require(bindir == Path("/opt")/(f.project+"-transport")
            and binary == bindir/"chezhi-private-unix", "private_ssh_scope")
    require(Path(SSHD).is_file() and Path(SSH).is_file(), "private_ssh_openssh_missing")
    require(absent(pwd.getpwnam, USER) and absent(pwd.getpwuid, uid)
            and absent(grp.getgrnam, GROUP) and absent(grp.getgrgid, gid),
            "private_ssh_existing_identity")
    work = f.root/"private-ssh-fixture"
    work.mkdir(mode=0o700)
    # Use ephemeral keys only, never the runner's normal SSH identity.
    for name in ("host", "client", "foreign"):
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", str(work/name)], check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    keys = bindir/"authorized_keys"
    conf = work/"sshd_config"
    pidfile = work/"sshd.pid"
    known = work/"known_hosts"
    proc = None
    user_created = group_created = keys_created = run_dir_created = False
    privsep = Path("/run/sshd")
    try:
        root("/usr/sbin/groupadd", "-g", gid, GROUP)
        group_created = True
        # OpenSSH with UsePAM=no must see a non-locked account. A discarded
        # random password hash avoids unlocking any usable password;
        # password and keyboard-interactive auth are explicitly disabled.
        password_hash = subprocess.run(["/usr/bin/openssl", "passwd", "-6", "-stdin"],
            input=(secrets.token_hex(32)+"\n").encode(), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=10).stdout.decode().strip()
        root("/usr/sbin/useradd", "--no-log-init", "-M", "-N", "-u", uid, "-g", GROUP,
             "-d", bindir, "-s", "/bin/sh", "-p", password_hash, USER)
        user_created = True
        record = pwd.getpwnam(USER)
        require(record.pw_uid == uid and record.pw_gid == gid and record.pw_dir == str(bindir)
                and os.getgrouplist(USER, gid) == [gid], "private_ssh_account_boundary")
        # root-owned home and authorized_keys; the restricted account
        # cannot change its own keys, helper, shell or environment.
        key_source = work/"authorized"
        key_source.write_text("restrict "+(work/"client.pub").read_text().strip()+"\n")
        root("/usr/bin/install", "-o", 0, "-g", 0, "-m", "0644", key_source, keys)
        keys_created = True
        if not os.path.lexists(privsep):
            root("/usr/bin/mkdir", "-m", "0755", privsep)
            run_dir_created = True
        require(privsep.is_dir() and not privsep.is_symlink()
                and privsep.stat().st_uid == 0 and not privsep.stat().st_mode & 0o022,
                "private_ssh_privsep")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        require(port >= 1024, "private_ssh_port")
        conf.write_text("\n".join([
            "AddressFamily inet", "ListenAddress 127.0.0.1", "Port "+str(port),
            "HostKey "+str(work/"host"), "PidFile "+str(pidfile),
            "AllowUsers "+USER, "PermitRootLogin no", "UsePAM no",
            "PubkeyAuthentication yes", "AuthenticationMethods publickey",
            "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PermitEmptyPasswords no", "HostbasedAuthentication no",
            "AuthorizedKeysFile "+str(keys), "StrictModes yes",
            "ForceCommand "+str(binary)+" connect",
            "DisableForwarding yes", "AllowTcpForwarding no",
            "AllowStreamLocalForwarding no", "AllowAgentForwarding no",
            "X11Forwarding no", "GatewayPorts no", "PermitTunnel no",
            "PermitOpen none", "PermitListen none", "PermitTTY no",
            "PermitUserEnvironment no", "PermitUserRC no",
            "PrintMotd no", "PrintLastLog no", "MaxSessions 1",
            "MaxAuthTries 2", "LoginGraceTime 10", "LogLevel ERROR",
            ""
        ]))
        root(SSHD, "-t", "-f", conf)
        effective = root(SSHD, "-T", "-f", conf, "-C",
                         f"user={USER},host=localhost,addr=127.0.0.1").decode()
        for key, value in (
            ("listenaddress", f"127.0.0.1:{port}"), ("forcecommand", str(binary)+" connect"),
            ("authenticationmethods", "publickey"), ("passwordauthentication", "no"),
            ("kbdinteractiveauthentication", "no"), ("disableforwarding", "yes"),
            ("permittty", "no"), ("permituserenvironment", "no"), ("permituserrc", "no"),
            ("permitrootlogin", "no"), ("allowtcpforwarding", "no"),
        ):
            require(key+" "+value in effective.splitlines(), "private_ssh_effective_"+key)
        known.write_text(f"[127.0.0.1]:{port} "+(work/"host.pub").read_text().strip()+"\n")
        proc = subprocess.Popen(["/usr/bin/sudo", "-n", SSHD, "-D", "-e", "-f", str(conf)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        deadline = time.monotonic()+10
        while True:
            require(proc.poll() is None and time.monotonic()<deadline, "private_ssh_startup")
            if pidfile.exists():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.25):
                        break
                except OSError:
                    pass
            time.sleep(.1)

        def client(key="client", extra=(), remote=("chezhi-admin-connect-v1",)):
            return [SSH, "-F", "none", "-T", "-o", "BatchMode=yes",
                    "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                    "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+str(known),
                    "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no",
                    "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
                    "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
                    "-o", "PreferredAuthentications=publickey",
                    "-o", "ControlMaster=no", "-p", str(port), "-i", str(work/key),
                    *extra, "-l", USER, "127.0.0.1", *remote]

        def request(route):
            return relay_exchange(f, ca, host, route, fixture_command=client(), identity=identity)
        status, _, body = request("/login")
        require(status == 200 and 'name="login_csrf"' in body, "private_ssh_real_tls_login")
        status, headers, _ = request("/")
        require(status == 303 and headers.get("Location") == "/login", "private_ssh_password_gate")
        require(request("/readyz")[0] == 404, "private_ssh_forbidden_route")
        for remote in (("printf fixture-escape",), (), ("chezhi-admin-connect-v1 extra",)):
            r = subprocess.run(client(remote=remote), input=b"", stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=10)
            require(r.returncode == 1 and not r.stdout and REJECT in r.stderr.splitlines(),
                    "private_ssh_forced_command_rc_"+str(r.returncode))
        r = subprocess.run(client(key="foreign"), input=b"", stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=10)
        require(r.returncode == 255 and not r.stdout and b"Permission denied" in r.stderr,
                "private_ssh_foreign_key")
        # Open a direct-tcpip channel toward a loopback fixture address.
        # No shell is requested; sshd must reject the channel itself.
        r = subprocess.run(client(extra=("-W", "127.0.0.1:18443"), remote=()),
                           input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        require(r.returncode == 255 and not r.stdout and b"administratively prohibited" in r.stderr,
                "private_ssh_forwarding_denial")
        require(request("/login")[0] == 200, "private_ssh_after_denial")
        print("L4_REAL_SSH_FORCED_COMMAND_KEY_FORWARDING_AND_MTLS PASS", flush=True)
        verify_browser_proxy(f, ca, host, identity, work, known, port)
    finally:
        if proc is not None:
            # Terminate only our exact child daemon, never system sshd.
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            require(proc.poll() is not None, "private_ssh_daemon_cleanup")
        if user_created:
            root("/usr/sbin/userdel", USER)
        if group_created:
            # userdel may remove the same-name primary group automatically
            # (USERGROUPS_ENAB). Inspect the exact identity before deletion.
            if not absent(grp.getgrnam, GROUP):
                require(grp.getgrnam(GROUP).gr_gid == gid, "private_ssh_cleanup_group_changed")
                root("/usr/sbin/groupdel", GROUP)
            require(absent(grp.getgrgid, gid), "private_ssh_cleanup_gid_remains")
        if keys_created:
            root("/usr/bin/rm", "-f", "--", keys)
        if run_dir_created:
            root("/usr/bin/rmdir", privsep)
        require(absent(pwd.getpwnam, USER) and absent(pwd.getpwuid, uid)
                and absent(grp.getgrnam, GROUP) and absent(grp.getgrgid, gid)
                and not os.path.lexists(keys), "private_ssh_identity_cleanup")
        print("L4_PRIVATE_SSH_EXACT_RESOURCE_CLEANUP PASS", flush=True)


def verify_browser_proxy(f, ca, host, identity, work, known, ssh_port):
    # Exact executable built from this checkout in the hosted CI step.
    binary = Path(os.environ.get("RUNNER_TEMP", ""))/"chezhi-private-browser-proxy"
    require(binary.is_absolute() and binary.is_file() and not binary.is_symlink()
            and binary.stat().st_uid == os.geteuid() and os.access(binary, os.X_OK),
            "private_browser_fixture_binary")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        local_port = reserve.getsockname()[1]
    proc = subprocess.Popen([str(binary), "-admin-host", host, "-ssh-client", SSH,
        "-ssh-address", "127.0.0.1", "-ssh-user", USER, "-known-hosts", str(known),
        "-identity", str(work/"client"), "-ssh-port", str(ssh_port), "-local-port", str(local_port)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic()+8
        while True:
            require(proc.poll() is None and time.monotonic()<deadline, "private_browser_proxy_startup")
            try:
                with socket.create_connection(("127.0.0.1", local_port), timeout=.25):
                    break
            except OSError:
                time.sleep(.1)
        def request(route, *, target=host, certificate=True, trusted=True):
            # Actual HTTPS over HTTP CONNECT; client verifies original DNS
            # name and TLS CA, never trusts the local proxy as a TLS endpoint.
            ctx = ssl.create_default_context(cafile=ca) if trusted else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if certificate:
                ctx.load_cert_chain(*identity)
            conn = http.client.HTTPSConnection("127.0.0.1", local_port, context=ctx, timeout=10)
            conn.set_tunnel(target, 443, headers={"Host": target+":443"})
            try:
                conn.request("GET", route, headers={"Host": target, "Accept": "text/html", "Connection":"close"})
                response = conn.getresponse()
                body = response.read((2<<20)+1)
                require(len(body)<=2<<20, "private_browser_proxy_response_limit")
                return response.status, response.headers, body
            finally:
                conn.close()

        status, _, body = request("/login")
        require(status == 200 and b'name="login_csrf"' in body, "private_browser_proxy_real_login")
        status, headers, _ = request("/")
        require(status == 303 and headers.get("Location") == "/login", "private_browser_proxy_password_gate")
        require(request("/readyz")[0] == 404 and request("/api/v2/licenses/challenge")[0] == 404,
                "private_browser_proxy_route_boundary")
        try:
            request("/login", trusted=False)
        except ssl.SSLCertVerificationError:
            pass
        else:
            require(False, "private_browser_proxy_untrusted_tls_accepted")
        try:
            request("/login", certificate=False)
        except ssl.SSLError as exc:
            require(exc.reason in ("TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_BAD_CERTIFICATE",
                                  "SSLV3_ALERT_HANDSHAKE_FAILURE"), "private_browser_proxy_unexpected_tls_error")
        else:
            require(False, "private_browser_proxy_no_client_cert")
        try:
            request("/login", target="foreign.fixture.invalid")
        except OSError as exc:
            require("403" in str(exc), "private_browser_proxy_wrong_target_response")
        else:
            require(False, "private_browser_proxy_wrong_target")
        require(request("/login")[0] == 200, "private_browser_proxy_after_denial")
        print("L4_REAL_CONNECT_SSH_UNIX_MTLS_HTTPS_CHAIN PASS", flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        require(proc.poll() is not None, "private_browser_proxy_cleanup")
