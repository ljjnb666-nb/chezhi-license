"""Hosted-only real host UID to isolated Docker mTLS transport fixture.

No SSH account installation, sshd changes, production mount or publication.
The fixed /run socket must be absent; never replace existing state.
"""
import os
from pathlib import Path
import re
import ssl
import subprocess
import time

from compose_plan import require
from host_probe_fixture import relay_exchange
from private_ssh_fixture import verify_ssh_transport

BROKER_UID = 65535
PEER_UID = 26090
PEER_GID = 26091
OTHER_UID = 26092
SOCKET_DIR = Path("/run/chezhi-private-admin")


def root_command(*args):
    return subprocess.run(["/usr/bin/sudo", "-n", *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15).stdout


def verify_unix_transport(f, ca, host, identity):
    before = f.inventory()
    require(before["admin-gateway"] == "exited", "private_unix_access_not_stopped")
    image = f.run(["image", "inspect", "--format", "{{.Id}}", "chezhi-l2-private-unix:ci"])
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "private_unix_image")
    name = f.project+"-private-unix-probe"
    extraction = f.project+"-private-unix-extract"
    # /run is appropriate for sockets, not executables: hardened Linux
    # systems may mount it noexec. Keep the helper in a distinct root-owned
    # disposable directory on the host executable filesystem.
    bindir = Path("/opt")/(f.project+"-transport")
    # Paths are fixed or derived exclusively from the hosted fixture scope.
    require(not os.path.lexists(SOCKET_DIR) and not os.path.lexists(bindir), "private_unix_existing_path")
    require(f.run(["ps", "-aq", "--filter", "name=^/"+name+"$"]) == ""
            and f.run(["ps", "-aq", "--filter", "name=^/"+extraction+"$"]) == "",
            "private_unix_existing_container")
    made_socket = made_bin = False
    try:
        root_command("/usr/bin/mkdir", "-m", "0750", str(SOCKET_DIR))
        made_socket = True
        root_command("/usr/bin/chown", f"{BROKER_UID}:{PEER_GID}", str(SOCKET_DIR))
        root_command("/usr/bin/mkdir", "-m", "0755", str(bindir))
        made_bin = True
        tmp = f.root/"private-unix-binary"
        f.run(["create", "--name", extraction, "--network", "none", image])
        f.run(["cp", extraction+":/chezhi-private-unix", str(tmp)])
        f.run(["rm", extraction])
        binary = bindir/"chezhi-private-unix"
        root_command("/usr/bin/install", "-o", "0", "-g", "0", "-m", "0555", str(tmp), str(binary))
        cid = f.run(["run", "-d", "--name", name, "--pull", "never",
                     "--network", "container:"+f.ids["postgres"],
                     "--user", f"{BROKER_UID}:{PEER_GID}", "--read-only", "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges", "--memory", "32m", "--pids-limit", "32",
                     "--mount", f"type=bind,src={SOCKET_DIR},dst={SOCKET_DIR}",
                     image, "serve", str(PEER_UID)])
        require(re.fullmatch(r"[0-9a-f]{64}", cid), "private_unix_container")
        require(f.run(["inspect", "--format", "{{len .HostConfig.PortBindings}}", cid]) == "0"
                and f.run(["inspect", "--format", "{{len .Mounts}}", cid]) == "1",
                "private_unix_boundary")
        socket = SOCKET_DIR/"relay.sock"
        deadline = time.monotonic()+10
        while True:
            try:
                root_command("/usr/bin/test", "-S", str(socket))
                break
            except subprocess.CalledProcessError:
                require(time.monotonic()<deadline, "private_unix_startup")
                time.sleep(.2)
        require(root_command("/usr/bin/stat", "-c", "%u:%g:%a", str(socket)).decode().strip()
                == f"{BROKER_UID}:{PEER_GID}:660", "private_unix_socket_mode")

        def unprivileged(uid):
            return ["/usr/bin/sudo", "-n", "/usr/bin/setpriv", "--reuid", str(uid), "--regid", str(PEER_GID),
                    "--clear-groups", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all",
                    "--bounding-set=-all", "/usr/bin/env", "-i"]

        def command(uid, original="chezhi-admin-connect-v1"):
            return unprivileged(uid)+["SSH_ORIGINAL_COMMAND="+original, str(binary), "connect"]

        # Prove that the runner can execute the exact helper with the intended
        # credentials, rather than treating an exec failure as a security PASS.
        for uid in (PEER_UID, OTHER_UID):
            for option, expected in (("-u", str(uid)), ("-g", str(PEER_GID)), ("-G", str(PEER_GID))):
                probe = subprocess.run(unprivileged(uid)+["/usr/bin/id", option],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
                require(probe.returncode == 0 and probe.stdout.decode().strip() == expected,
                        "private_unix_effective_identity_rc_"+str(probe.returncode))
        require(root_command("/usr/bin/stat", "-c", "%u:%g:%a", str(binary)).decode().strip() == "0:0:555",
                "private_unix_helper_mode")
        # This error is emitted only by the helper itself, never by sudo or
        # setpriv. Do not print arbitrary stderr (potential sensitive data).
        expected_error = b"private admin transport unavailable"
        wrong = subprocess.run(command(PEER_UID, "invalid-command"), input=b"",
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
        require(wrong.returncode == 1 and not wrong.stdout
                and expected_error in wrong.stderr.splitlines(),
                "private_unix_wrong_command_rc_"+str(wrong.returncode)
                +"_helper_marker_"+str(expected_error in wrong.stderr.splitlines()).lower())
        print("L4_PRIVATE_UNIX_ACTUAL_HELPER_COMMAND_DENIAL PASS", flush=True)

        # Use actual TLS ClientHello bytes to prove the same-group wrong UID
        # cannot receive a server handshake. A correct UID must succeed below.
        ctx = ssl.create_default_context(cafile=ca)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_hostname=host)
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = outgoing.read()
        require(bool(hello), "private_unix_client_hello")
        def request(route, **kwargs):
            return relay_exchange(f, ca, host, route, fixture_command=command(PEER_UID),
                                  identity=identity, **kwargs)
        status, headers, body = request("/login")
        require(status == 200 and 'name="login_csrf"' in body, "private_unix_real_login_page")
        # Positive path must work before interpreting a negative result.
        denied = subprocess.run(command(OTHER_UID), input=hello, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=8)
        require(denied.returncode in (0, 1) and not denied.stdout,
                "private_unix_wrong_uid_rc_"+str(denied.returncode))
        require(request("/login")[0] == 200, "private_unix_valid_peer_after_denial")
        status, headers, _ = request("/")
        require(status == 303 and headers.get("Location") == "/login", "private_unix_application_gate")
        require(request("/readyz")[0] == 404 and request("/api/v2/licenses/challenge")[0] == 404,
                "private_unix_forbidden_route")
        print("L4_PRIVATE_REAL_HOST_UID_UNIX_TO_MTLS_ORIGIN PASS", flush=True)
        verify_ssh_transport(f, ca, host, identity, bindir, binary, PEER_UID, PEER_GID)
    finally:
        f.run(["rm", "-f", name], allow_failure=True)
        f.run(["rm", "-f", extraction], allow_failure=True)
        if made_socket:
            root_command("/usr/bin/rm", "-f", "--", str(SOCKET_DIR/"relay.sock"))
            root_command("/usr/bin/rmdir", str(SOCKET_DIR))
        if made_bin:
            root_command("/usr/bin/rm", "-f", "--", str(bindir/"chezhi-private-unix"))
            root_command("/usr/bin/rmdir", str(bindir))
        require(f.inventory() == before, "private_unix_runtime_changed")
