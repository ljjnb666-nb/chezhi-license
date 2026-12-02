"""M8.4 hosted-only private transport fixture. Real OpenSSH and frozen gateway.
Synthetic TLS origin, not production or a phone. No external bind or real card.
"""
import contextlib
import http.client
import http.server
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time

HOST="license.example.invalid"
GATEWAY=18445
ORIGIN=18443
DIAG=18444
DB=55439

def run(*args, **kw):
    return subprocess.run(list(map(str,args)),check=True,timeout=20,**kw)

def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def await_port(port,proc):
    for _ in range(100):
        if proc.poll() is not None: raise RuntimeError("fixture process exited")
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.2): return
        except OSError: time.sleep(.1)
    raise AssertionError("listener not ready")

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert os.environ.get("GITHUB_REPOSITORY")=="ljjnb666-nb/chezhi-license"
    binary=Path(os.environ["M8_GATEWAY_BIN"]).resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="m8-private-",dir=Path.home()) as tmp, contextlib.ExitStack() as stack:
        root=Path(tmp)
        def process(args,env=None):
            p=subprocess.Popen(list(map(str,args)),env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def stop():
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=8)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
            stack.callback(stop)
            return p
        def openssl(*args):
            run("openssl",*args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def make_ca(name):
            ca,key=root/(name+".pem"),root/(name+".key")
            openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","10","-subj","/CN="+name,
                    "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-out",ca,"-keyout",key)
            return ca,key
        def leaf(name,ca,cakey,san):
            cert,key,csr,ext=(root/(name+suffix) for suffix in (".pem",".key",".csr",".ext"))
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n")
            openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",key,"-out",csr)
            openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",cakey,"-CAcreateserial","-days","9","-extfile",ext,"-out",cert)
            return cert,key
        origin_ca,origin_ca_key=make_ca("origin-fixture-ca")
        gateway_ca,gateway_ca_key=make_ca("gateway-fixture-ca")
        origin_cert,origin_key=leaf("origin-fixture",origin_ca,origin_ca_key,"IP:127.0.0.1")
        gateway_cert,gateway_key=leaf("gateway-fixture",gateway_ca,gateway_ca_key,"IP:127.0.0.1,DNS:"+HOST)
        calls=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                calls.append(self.path)
                data=b'{"version":"v2","request_id":"0123456789abcdef0123456789abcdef","error":{"code":"authorization_denied"}}'
                self.send_response(403)
                self.send_header("Content-Type","application/json")
                self.send_header("X-Request-ID","0123456789abcdef0123456789abcdef")
                self.send_header("Content-Length",str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        server=http.server.ThreadingHTTPServer(("127.0.0.1",ORIGIN),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(origin_cert,origin_key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        stack.callback(server.server_close);stack.callback(server.shutdown)
        sentinels=[]
        for port in (DIAG,DB):
            sock=socket.socket();sock.bind(("127.0.0.1",port));sock.listen();sock.settimeout(.1)
            sentinels.append(sock);stack.callback(sock.close)
        gateway=process([binary],dict(os.environ,CHEZHI_GATEWAY_HOST=HOST,
                         CHEZHI_GATEWAY_ORIGIN_CA=str(origin_ca),CHEZHI_GATEWAY_TLS_CERT=str(gateway_cert),
                         CHEZHI_GATEWAY_TLS_KEY=str(gateway_key)))
        await_port(GATEWAY,gateway)
        # An independent sshd bound only to loopback; use the existing
        # disposable hosted runner account, not a production identity.
        user=run("id","-un",capture_output=True,text=True).stdout.strip()
        hostkey,clientkey,wrongkey=(root/name for name in ("host","client","wrong"))
        for key in (hostkey,clientkey,wrongkey):
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",key)
        authorized=root/"authorized_keys"
        authorized.write_text('restrict,port-forwarding,permitopen="127.0.0.1:18445" '+clientkey.with_suffix(".pub").read_text())
        sshport=available_port()
        known=root/"known_hosts"
        known.write_text(f"[127.0.0.1]:{sshport} "+hostkey.with_suffix(".pub").read_text())
        wrongknown=root/"wrong_known_hosts"
        wrongknown.write_text(f"[127.0.0.1]:{sshport} "+wrongkey.with_suffix(".pub").read_text())
        config=root/"sshd_config"
        config.write_text(f"""Port {sshport}
ListenAddress 127.0.0.1
HostKey {hostkey}
PidFile {root/'sshd.pid'}
AuthorizedKeysFile {authorized}
AllowUsers {user}
StrictModes yes
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM yes
AllowTcpForwarding local
PermitOpen 127.0.0.1:18445
PermitListen none
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
PermitTunnel no
PermitUserRC no
GatewayPorts no
MaxSessions 0
LogLevel ERROR
""")
        run("sudo","/usr/sbin/sshd","-t","-f",config)
        run("sudo","/usr/sbin/sshd","-f",config)
        pid=int((root/"sshd.pid").read_text())
        stack.callback(lambda:run("sudo","kill","-TERM",pid))
        def ssh_args(identity=clientkey,hosts=known):
            return ["ssh","-F","/dev/null","-p",str(sshport),"-i",str(identity),
                    "-o","IdentitiesOnly=yes","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
                    "-o","UserKnownHostsFile="+str(hosts),"-o","GlobalKnownHostsFile=/dev/null",
                    "-o","ExitOnForwardFailure=yes","-o","ConnectTimeout=3",
                    "-o","ServerAliveInterval=2","-o","ServerAliveCountMax=2"]
        target=user+"@127.0.0.1"
        local=available_port()
        def tunnel(dest,port=local):
            p=process(ssh_args()+["-N","-T","-L",f"127.0.0.1:{port}:127.0.0.1:{dest}",target])
            await_port(port,p)
            return p
        p=tunnel(GATEWAY)
        def request(path="/api/v2/licenses/challenge",host=HOST,ca=gateway_ca,servername=HOST,port=local):
            # Deliberate fixture dial override, simulates a trusted local
            # hostname mapping without touching system DNS or hosts.
            context=ssl.create_default_context(cafile=str(ca))
            conn=http.client.HTTPSConnection(servername,443,context=context,timeout=5)
            conn._create_connection=lambda *args,**kw:socket.create_connection(("127.0.0.1",port),timeout=5)
            try:
                conn.request("POST",path,b"{}",{"Host":host,"Content-Type":"application/json"})
                response=conn.getresponse()
                return response.status,response.read()
            finally:conn.close()
        assert request()[0]==403 and calls==["/api/v2/licenses/challenge"]
        for path in ("/","/login","/readyz","/metrics","/backup","/api/v1/licenses/activate"):
            assert request(path)[0]==404
        assert request(host=HOST+":18445")[0]==404
        assert request(host="127.0.0.1")[0]==404
        assert len(calls)==1
        for ca,servername in ((origin_ca,HOST),(gateway_ca,"wrong.example.invalid")):
            try:request(ca=ca,servername=servername)
            except ssl.SSLCertVerificationError:pass
            else:raise AssertionError("invalid TLS trust accepted")
        print("M8_PRIVATE_GATEWAY_HOST_TLS_AND_API_BOUNDARY_PASS",flush=True)
        def denied(*args,identity=clientkey,hosts=known):
            result=subprocess.run(ssh_args(identity,hosts)+list(args)+[target],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
            assert result.returncode!=0
        denied("-T") # session channel denied by MaxSessions=0
        denied("-N","-T",identity=wrongkey)
        denied("-N","-T",hosts=wrongknown)
        denied("-N","-T","-R","127.0.0.1:0:127.0.0.1:18445")
        for dest in (ORIGIN,DIAG,DB):
            deniedport=available_port()
            tunnel(dest,deniedport)
            try:request(port=deniedport)
            except (OSError,http.client.HTTPException):pass
            else:raise AssertionError("forbidden destination reachable")
        assert len(calls)==1
        for sock in sentinels:
            try:conn,_=sock.accept()
            except socket.timeout:pass
            else:conn.close();raise AssertionError("forbidden listener reached")
        print("M8_PRIVATE_SSH_KEY_SESSION_FORWARD_RESTRICTIONS_PASS",flush=True)
        p.terminate();p.wait(timeout=5)
        try:request()
        except (OSError,http.client.HTTPException):pass
        else:raise AssertionError("request survived disconnected tunnel")
        p=tunnel(GATEWAY)
        assert request()[0]==403 and len(calls)==2
        print("M8_PRIVATE_DISCONNECT_RECONNECT_PASS",flush=True)
        print("M8_PRIVATE_TRANSPORT_FIXTURE_PASS hosted Linux synthetic origin; not phone or Windows",flush=True)

if __name__=="__main__":
    main()
