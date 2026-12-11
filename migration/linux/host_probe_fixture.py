"""Hosted-only real TLS integration for the fixed local probe."""
import os
import http.client
import io
import urllib.parse
import select
import ssl
import subprocess
import time
from pathlib import Path
import sys
import compose_lifecycle_fixture as base
import host_evidence as h
from compose_plan import require

def relay_exchange(f, ca, host, route, *, header_host=None, assertion=None, server_name=None,
                   container=None, identity=None, fields=None, origin=None, cookie=None, accept="text/html",
                   fixture_command=None):
    """Actual TLS over a fixed docker exec stdio stream. No listener on host."""
    if fixture_command is not None:
        # Only trusted hosted test code supplies a subprocess argv here.
        args = fixture_command
    else:
        args = base.DOCKER + ["exec", "-i", "--user", "65535:65535",
                              container or f.ids["admin-gateway"], "/app/chezhi-admin-relay"]
    ctx = ssl.create_default_context(cafile=ca)
    if identity is not None:
        ctx.load_cert_chain(*identity)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=server_name or host)
    deadline = time.monotonic()+10
    with subprocess.Popen(args, env=f.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, bufsize=0) as proc:
        def flush():
            while outgoing.pending:
                data = memoryview(outgoing.read())
                while data:
                    remaining = deadline-time.monotonic()
                    require(remaining > 0 and select.select([], [proc.stdin], [], remaining)[1],
                            "private_relay_write_timeout")
                    count = os.write(proc.stdin.fileno(), data)
                    require(count > 0, "private_relay_write")
                    data = data[count:]

        def advance(operation):
            while True:
                try:
                    result = operation()
                    flush()
                    return result
                except ssl.SSLWantReadError:
                    flush()
                    remaining = deadline-time.monotonic()
                    require(remaining > 0 and select.select([proc.stdout], [], [], remaining)[0],
                            "private_relay_read_timeout")
                    data = os.read(proc.stdout.fileno(), 16384)
                    require(bool(data), "private_relay_unexpected_eof")
                    incoming.write(data)
                except ssl.SSLWantWriteError:
                    flush()

        try:
            advance(tls.do_handshake)
            method = "GET" if fields is None else "POST"
            require(accept in ("text/html", "application/json"), "private_relay_accept")
            request = (method+" "+route+" HTTP/1.1\r\nHost: "+(header_host or host)+
                       "\r\nAccept: "+accept+"\r\nConnection: close\r\n")
            if assertion is not None:
                request += "Cf-Access-Jwt-Assertion: "+assertion+"\r\n"
            if cookie is not None:
                request += "Cookie: "+cookie+"\r\n"
            body = b""
            if fields is not None:
                body = urllib.parse.urlencode(fields).encode("ascii")
                request += ("Origin: "+(origin or "https://"+host)+"\r\n"
                            "Content-Type: application/x-www-form-urlencoded\r\n"
                            "Content-Length: "+str(len(body))+"\r\n")
            request = (request+"\r\n").encode("ascii")+body
            require(advance(lambda: tls.write(request)) == len(request), "private_relay_request")

            class TLSReader(io.RawIOBase):
                def readable(self):
                    return True

                def readinto(self, buf):
                    try:
                        data = advance(lambda: tls.read(len(buf)))
                    except ssl.SSLZeroReturnError:
                        return 0
                    buf[:len(data)] = data
                    return len(data)

            class ResponseSocket:
                def makefile(self, *args, **kwargs):
                    return io.BufferedReader(TLSReader())

            response = http.client.HTTPResponse(ResponseSocket(), method=method)
            try:
                response.begin()
                require(response.version == 11, "private_relay_http")
                data = response.read((2 << 20)+1)
                require(len(data) <= (2 << 20) and response.read(1) == b"", "private_relay_response_limit")
                return response.status, response.headers, data.decode("utf-8")
            finally:
                response.close()
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def relay_status(f, ca, host, route, **kwargs):
    return str(relay_exchange(f, ca, host, route, **kwargs)[0])


def verify_private_relay(f, ca, host):
    before = f.inventory()
    # Unprivileged relay process has no read permission for the admin inputs.
    require(f.run(["exec", "--user", "65535:65535", f.ids["admin-gateway"],
                   "sh", "-ec", "test ! -r /admin/tls-key && test ! -r /admin/access.conf"]) is not None,
            "private_relay_secret_boundary")
    bad = subprocess.run(base.DOCKER+["exec", "-i", "--user", "65535:65535",
                         f.ids["admin-gateway"], "/app/chezhi-admin-relay", "127.0.0.1:55439"],
                         env=f.env, input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    require(bad.returncode == 2 and not bad.stdout, "private_relay_argument_rejected")
    for route, header_host, assertion, want in (
        ("/login", host, None, "403"),
        ("/login", host, "invalid-token", "403"),
        ("/login", "foreign-probe.invalid", None, "404"),
        ("/readyz", host, None, "404"),
        ("/api/v2/licenses/challenge", host, None, "404"),
    ):
        require(relay_status(f, ca, host, route, header_host=header_host, assertion=assertion) == want,
                "private_relay_auth_or_route")
    try:
        relay_status(f, ca, host, "/login", server_name="wrong-tls.invalid")
    except ssl.SSLCertVerificationError:
        pass
    else:
        require(False, "private_relay_wrong_tls_name_accepted")
    require(f.inventory() == before, "private_relay_changed_runtime")
    print("L4_FIXED_STDIO_TLS_RELAY_AUTH_AND_ROUTE_DENIAL PASS", flush=True)


def main(root):
    f=base.Fixture(root)
    paths={"license":str(root/"probe-ca"),"admin":str(root/"probe-admin-ca")}
    pins={r:h.trust.sha(h.trust.read_regular(Path(p),8192)) for r,p in paths.items()}
    hosts={"license":"license.fixture.invalid","admin":"admin.fixture.invalid"}
    before=f.inventory()
    require(f.eventually(lambda:h.probe_routes(f.ids["postgres"],f.image_ids["admin-gateway"],
                 hosts,paths,pins,lambda args:f.run(args,timeout=12,allow_failure=True))),
            "host_probe_fixture_failed")
    require(f.inventory()==before,"host_probe_fixture_changed")
    print("compose_fixed_host_tls_negative_routes PASS",flush=True)
    verify_private_relay(f, paths["admin"], hosts["admin"])

if __name__=="__main__":
    require(len(sys.argv)==2,"host_probe_fixture_args")
    main(Path(sys.argv[1]))
