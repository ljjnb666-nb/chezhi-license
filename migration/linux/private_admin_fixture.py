"""Hosted-only real mTLS gateway, fixed relay and V12 PostgreSQL admin session.

Uses only the existing disposable CI project and synthetic owner/card data.
The old Access container is stopped temporarily, not reconfigured. No port
publication, no production credential/DB input, no persistent private mode.
"""
import hashlib
from http.cookies import SimpleCookie
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time

import compose_lifecycle_fixture as base
from compose_plan import require
from host_probe_fixture import relay_exchange
from private_unix_fixture import verify_unix_transport


def openssl(*args):
    return subprocess.run(["/usr/bin/openssl", *map(str, args)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout


def fixture_identity(root):
    client = root/"private-client-fixture"
    client.mkdir(mode=0o700)
    ca_key, ca_cert = client/"ca.key", client/"ca.pem"
    openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", "/CN=isolated-admin-fixture-ca",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", ca_key, "-out", ca_cert)
    ext = client/"extensions"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    def issue(name, serial):
        key, csr, cert = (client/(name+suffix) for suffix in (".key", ".csr", ".pem"))
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-subj", "/CN="+name, "-keyout", key, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-set_serial", serial, "-days", "1", "-extfile", ext, "-out", cert)
        key.chmod(0o600)
        return str(cert), str(key)
    valid, other = issue("fixture-owner", "101"), issue("fixture-other", "102")
    def prepare_policy(name, pin):
        policy = root/name
        policy.mkdir(mode=0o700)
        (policy/"client-ca").write_bytes(ca_cert.read_bytes())
        (policy/"client-pin").write_text(pin+"\n")
        for path in policy.iterdir():
            path.chmod(0o600)
        subprocess.run(["sudo", "chown", "-R", "65534:65534", str(policy)], check=True, timeout=10)
        return policy

    def fingerprint(identity):
        return hashlib.sha256(openssl("x509", "-in", identity[0], "-outform", "DER")).hexdigest()

    initial = prepare_policy("private-policy-fixture", fingerprint(valid))
    replacement = prepare_policy("private-policy-replacement", fingerprint(other))
    invalid = prepare_policy("private-policy-invalid", "0"*64)
    return initial, replacement, invalid, valid, other


def token(body, name):
    match = re.search(r'name="'+re.escape(name)+r'" value="([^"]+)"', body)
    require(match is not None, "private_admin_form_token_missing")
    return match[1]


def main(root):
    os.umask(0o077)
    f = base.Fixture(root)
    before = f.inventory()
    host = f.env["CHEZHI_ADMIN_HOST"]
    ca = str(root/"probe-admin-ca")
    password = (root/"bootstrap/secrets/owner-password").read_text().strip()
    require(bool(password), "private_admin_fixture_password")
    policy, replacement, invalid, valid, other = fixture_identity(root)
    name = f.project+"-private-admin-probe"
    require(f.run(["ps", "-aq", "--filter", "name=^/"+name+"$"]) == "", "private_admin_fixture_name")
    original = f.ids["admin-gateway"]
    stopped = False
    try:
        f.run(["stop", original])
        stopped = True
        require(f.inventory()["admin-gateway"] == "exited", "private_admin_old_gateway_not_stopped")
        def launch(selected_policy):
            cid = f.run(["run", "-d", "--name", name, "--pull", "never",
                         "--network", "container:"+f.ids["postgres"], "--read-only",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--user", "65534:65534", "--memory", "128m", "--pids-limit", "64",
                         "--mount", "type=bind,src="+str(root/"admin")+",dst=/admin,readonly",
                         "--mount", "type=bind,src="+str(selected_policy)+",dst=/private,readonly",
                         f.image_ids["admin-gateway"], "-edge-host", host,
                         "-private-client-ca", "/private/client-ca", "-private-client-pin", "/private/client-pin",
                         "-origin-ca", "/admin/origin-ca", "-cert", "/admin/tls-cert", "-key", "/admin/tls-key"])
            require(base.HEX_ID.fullmatch(cid), "private_admin_fixture_container")
            require(f.run(["inspect", "--format", "{{len .HostConfig.PortBindings}}", cid]) == "0",
                    "private_admin_published_port")
            return cid

        cid = launch(policy)

        def request(route, *, fields=None, cookie=None, origin=None, identity=valid, assertion=None, accept="text/html"):
            return relay_exchange(f, ca, host, route, container=cid, identity=identity,
                                  fields=fields, cookie=cookie, origin=origin, assertion=assertion, accept=accept)

        # Wait only for startup readiness; do not retry authenticated mutations.
        deadline = time.monotonic()+15
        while True:
            try:
                status, _, page = request("/login")
                break
            except (ValueError, OSError, ssl.SSLError):
                require(time.monotonic() < deadline, "private_admin_fixture_startup")
                time.sleep(.25)
        require(status == 200, "private_admin_login_page")
        login_csrf = token(page, "login_csrf")
        # A browser's Accept header selects the redirect; non-browser
        # requests must remain 401. Neither receives an authenticated session.
        status, headers, _ = request("/")
        require(status == 303 and headers.get("Location") == "/login"
                and not headers.get_all("Set-Cookie"), "private_admin_browser_password_gate_status_"+str(status))
        status, headers, _ = request("/", accept="application/json")
        require(status == 401 and not headers.get_all("Set-Cookie"), "private_admin_api_password_gate_status_"+str(status))
        def reject_identity(identity, cookie=None):
            try:
                request("/login", identity=identity, cookie=cookie)
            except ssl.SSLError as exc:
                # A transport timeout, broken fixture or certificate trust
                # failure on the client is not evidence of identity rejection.
                require(exc.reason in ("TLSV13_ALERT_CERTIFICATE_REQUIRED",
                                       "SSLV3_ALERT_BAD_CERTIFICATE",
                                       "TLSV1_ALERT_UNKNOWN_CA",
                                       "SSLV3_ALERT_HANDSHAKE_FAILURE"),
                        "private_admin_unexpected_tls_rejection")
            else:
                require(False, "private_admin_unapproved_identity")

        for identity in (None, other):
            reject_identity(identity)
        require(request("/login")[0] == 200, "private_admin_service_after_identity_denial")
        print("L4_PRIVATE_BROWSER_AND_API_PASSWORD_GATE PASS", flush=True)
        require(request("/login", assertion="fixture-forged")[0] == 403, "private_admin_jwt")
        require(request("/readyz")[0] == 404 and request("/api/v2/licenses/challenge")[0] == 404,
                "private_admin_forbidden_route")
        fields = dict(username="admin", password=password, login_csrf=login_csrf)
        require(request("/login", fields=fields, origin="https://foreign.invalid")[0] == 403,
                "private_admin_cross_origin")
        require(request("/login", fields=dict(fields, login_csrf="invalid"))[0] == 403,
                "private_admin_login_csrf")
        require(request("/login", fields=dict(fields, password="incorrect-fixture"))[0] == 401,
                "private_admin_bad_password")
        status, headers, _ = request("/login", fields=fields)
        require(status == 303 and headers.get("Location") == "/", "private_admin_login_redirect")
        cookies = headers.get_all("Set-Cookie") or []
        require(len(cookies) == 1, "private_admin_cookie_count")
        parsed = SimpleCookie()
        parsed.load(cookies[0])
        require(set(parsed) == {"__Host-chezhi_admin"}, "private_admin_cookie_name")
        session = parsed["__Host-chezhi_admin"]
        require(bool(session["secure"]) and bool(session["httponly"]) and not session["domain"]
                and session["path"] == "/" and session["samesite"].lower() == "strict"
                and re.fullmatch(r"[0-9a-f]{64}", session.value), "private_admin_cookie_security")
        cookie = session.key+"="+session.value
        status, _, body = request("/?view=issue", cookie=cookie)
        require(status == 200 and "人工发卡" in body, "private_admin_issue_workspace")
        csrf = token(body, "csrf")
        issue = dict(csrf=csrf, action="issue", days="30", quantity="1", amount_yuan="0.00",
                     sale_ref="l4-private-admin-fixture", channel="test", confirmed="yes")
        require(request("/?view=issue", fields=dict(issue, csrf="invalid"), cookie=cookie)[0] == 403,
                "private_admin_issue_csrf")
        require(request("/?view=issue", fields=issue, cookie=cookie, origin="https://foreign.invalid")[0] == 403,
                "private_admin_issue_cross_origin")
        status, _, body = request("/?view=cards&q=l4-private-admin-fixture", cookie=cookie)
        require(status == 200 and "无匹配记录" in body, "private_admin_rejected_issue_changed_data")
        status, _, body = request("/?view=issue", fields=issue, cookie=cookie)
        require(status == 200 and "已生成" in body, "private_admin_issue_failed")
        status, _, body = request("/?view=cards&q=l4-private-admin-fixture", cookie=cookie)
        require(status == 200 and "匹配 1 条" in body, "private_admin_card_search")
        card = token(body, "id")
        status, _, body = request("/?view=cards", fields=dict(csrf=csrf, action="revoke", id=card), cookie=cookie)
        require(status == 200 and "操作完成" in body, "private_admin_revoke")
        status, _, body = request("/?view=cards&q=l4-private-admin-fixture", cookie=cookie)
        require(status == 200 and "已吊销" in body, "private_admin_revoked_projection")
        require(request("/logout", fields={"logout_csrf":"invalid"}, cookie=cookie)[0] == 403,
                "private_admin_logout_csrf")
        status, headers, _ = request("/logout", fields={"logout_csrf":csrf}, cookie=cookie)
        require(status == 303 and headers.get("Location") == "/login", "private_admin_logout")
        status, headers, _ = request("/?view=cards", cookie=cookie)
        require(status == 303 and headers.get("Location") == "/login", "private_admin_session_replay")
        print("L4_REAL_PRIVATE_MTLS_OWNER_SESSION_CSRF_ISSUE_REVOKE_LOGOUT PASS", flush=True)

        # Planned replacement: revoke all existing business sessions before
        # stopping the old private gateway. The same-CA replacement is not
        # eligible until its separately provisioned exact pin is selected.
        def login_again(identity):
            status, _, page = request("/login", identity=identity)
            require(status == 200, "private_admin_rotation_login_page")
            status, headers, _ = request("/login", identity=identity,
                fields=dict(username="admin", password=password, login_csrf=token(page, "login_csrf")))
            require(status == 303 and headers.get("Location") == "/", "private_admin_rotation_login")
            parsed = SimpleCookie()
            values = headers.get_all("Set-Cookie") or []
            require(len(values) == 1, "private_admin_rotation_cookie")
            parsed.load(values[0])
            require(set(parsed) == {"__Host-chezhi_admin"}, "private_admin_rotation_cookie_name")
            session = parsed["__Host-chezhi_admin"]
            require(re.fullmatch(r"[0-9a-f]{64}", session.value), "private_admin_rotation_cookie_value")
            return session.key+"="+session.value

        active_a, active_b = login_again(valid), login_again(valid)
        require(active_a != active_b and request("/", cookie=active_a)[0] == 200
                and request("/", cookie=active_b)[0] == 200, "private_admin_rotation_sessions")
        status, _, page = request("/?view=issue", cookie=active_a)
        require(status == 200, "private_admin_rotation_csrf_page")
        status, headers, _ = request("/logout-all", cookie=active_a,
                                    fields={"logout_csrf": token(page, "csrf")})
        require(status == 303 and headers.get("Location") == "/login", "private_admin_rotation_logout_all")
        old_cookies = (cookie, active_a, active_b)
        for prior in old_cookies:
            status, headers, _ = request("/", cookie=prior)
            require(status == 303 and headers.get("Location") == "/login", "private_admin_rotation_old_session")
        reject_identity(other)
        original_private = cid
        f.run(["stop", original_private])
        require(f.run(["inspect", "--format", "{{.State.Status}}", original_private]) == "exited",
                "private_admin_rotation_old_process")
        f.run(["rm", original_private])
        require(f.run(["ps", "-aq", "--no-trunc", "--filter", "id="+original_private]) == "",
                "private_admin_rotation_old_container")
        require(f.inventory()["admin-gateway"] == "exited", "private_admin_rotation_no_access_fallback")

        # A malformed new pin must not start any gateway or enable Access.
        cid = launch(invalid)
        require(f.run(["wait", cid], timeout=15) == "1", "private_admin_invalid_pin_exit")
        require(f.run(["inspect", "--format", "{{.State.Status}}", cid]) == "exited",
                "private_admin_invalid_pin_still_running")
        f.run(["rm", cid])
        require(f.inventory()["admin-gateway"] == "exited", "private_admin_invalid_pin_fallback")
        print("L4_PRIVATE_ROTATION_STOP_AND_INVALID_PIN_FAIL_CLOSED PASS", flush=True)

        cid = launch(replacement)
        require(cid != original_private, "private_admin_rotation_identity_changed")
        deadline = time.monotonic()+15
        while True:
            try:
                status, _, _ = request("/login", identity=other)
                break
            except (ValueError, OSError):
                require(time.monotonic() < deadline, "private_admin_rotation_startup")
                time.sleep(.25)
        require(status == 200, "private_admin_replacement_login_page")
        for prior in old_cookies:
            reject_identity(valid, prior)
            status, headers, _ = request("/", identity=other, cookie=prior)
            require(status == 303 and headers.get("Location") == "/login", "private_admin_replacement_old_cookie")
        # The new certificate still requires the application password.
        current = login_again(other)
        require(current not in old_cookies, "private_admin_replacement_cookie")
        status, _, page = request("/?view=cards&q=l4-private-admin-fixture", identity=other, cookie=current)
        require(status == 200 and "已吊销" in page, "private_admin_rotation_business_data")
        status, _, page = request("/?view=issue", identity=other, cookie=current)
        require(status == 200, "private_admin_replacement_csrf")
        status, headers, _ = request("/logout", identity=other, cookie=current,
                                    fields={"logout_csrf": token(page, "csrf")})
        require(status == 303 and headers.get("Location") == "/login", "private_admin_replacement_logout")
        reject_identity(valid)
        print("L4_PRIVATE_ROTATION_OLD_CERT_AND_SESSIONS_DENIED_NEW_OWNER_PASS", flush=True)
        verify_unix_transport(f, ca, host, other)
    finally:
        # Only the unique disposable container is removed. Original exact ID
        # is restored, even when a negative assertion fails.
        f.run(["rm", "-f", name], allow_failure=True)
        if stopped:
            f.run(["start", original])
            require(f.eventually(lambda: f.gateway_status(True) == "403"), "private_admin_access_restore")
        require(f.inventory() == before, "private_admin_fixture_runtime_changed")
    print("L4_ORIGINAL_ACCESS_GATEWAY_RESTORED PASS", flush=True)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "private_admin_fixture_args")
    main(Path(sys.argv[1]))
