"""Exercise the existing server and logical backup with the optional projection."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import md5, sha256
import html
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
from threading import Barrier
import time

from check_fixture import HERE, ROOT

sys.path.insert(0, str(ROOT / "migration"))
from server_acceptance import Client, instance, port


SOURCE = "chezhi_server_m12_compat"
RESTORED = "chezhi_server_m12_restored"
RUNTIME = "chezhi_runtime"
BINARY = "/m10-fixture/chezhi-server"


def run(*command, **kwargs):
    return subprocess.run(command, check=True, timeout=60, text=True, **kwargs)


def sql(database, statement):
    return run("psql", "-XqwAt", "-v", "ON_ERROR_STOP=1", "-d", database,
               input=statement, stdout=subprocess.PIPE).stdout.strip()


def db_env(database, user):
    return os.environ | {
        "CHEZHI_DATABASE_URL": f"host={os.environ['PGHOST']} dbname={database} user={user} sslmode=disable",
    }


def cmd(database, user, *args, **extra):
    return run(BINARY, *args, env=db_env(database, user) | extra, capture_output=True)


def verify(database):
    cmd(database, "postgres", "db-check", "--migrator")
    cmd(database, RUNTIME, "db-check", "--runtime")


def business_rows(database):
    return sql(database, """SELECT jsonb_build_array(
        (SELECT jsonb_agg(to_jsonb(o) ORDER BY ref) FROM public.chezhi_orders o),
        (SELECT jsonb_agg(to_jsonb(c) ORDER BY position) FROM public.chezhi_cards c),
        (SELECT jsonb_build_array(last_value,is_called) FROM public.chezhi_cards_position_seq),
        (SELECT jsonb_agg(to_jsonb(i) ORDER BY deployment,nonce) FROM chezhi_offline_activation.issuance i));""")


def batch_issue(client, cookie, csrf, ref):
    status, _, body = client.form("/?view=issue", dict(csrf=csrf, action="issue", preset="30",
        quantity=100, amount_yuan="5.00", confirmed="yes", channel="test", sale_ref=ref), cookie)
    rendered = re.search(r'<textarea readonly aria-label="生成卡密">(.*?)</textarea>', body, re.S)
    return status, rendered


def exercise_writes(database, client, peer, cookie, ref, key):
    # Both batches contend for one statistics shard, as in a worst-case rollout.
    first = ref + "-batch-a"
    shard = md5(first.encode(), usedforsecurity=False).digest()[0] % 16
    for i in range(1024):
        second = f"{ref}-batch-{i}"
        if md5(second.encode(), usedforsecurity=False).digest()[0] % 16 == shard:
            break
    else:
        raise AssertionError("could not generate same-shard fixture orders")
    csrf = client.csrf("/?view=issue", cookie)
    ready = Barrier(3, timeout=5)

    def batch(endpoint, order):
        ready.wait()
        started = time.monotonic()
        status, rendered = batch_issue(endpoint, cookie, csrf, order)
        assert status == 200 and rendered, ("batch issue", status)
        keys = html.unescape(rendered[1]).split()
        assert len(keys) == len(set(keys)) == 100
        return round((time.monotonic() - started) * 1000, 1), [sha256(key.encode()).hexdigest() for key in keys]

    with ThreadPoolExecutor(3) as pool:
        batches = [pool.submit(batch, endpoint, order) for endpoint, order in ((client, first), (peer, second))]
        ready.wait()
        started = time.monotonic()
        assert client.license("activate", key, "projection-fixture-device")["data"]["valid"]
        activate_ms = round((time.monotonic() - started) * 1000, 1)
        results = [job.result() for job in batches]
    for order, (_, expected) in zip((first, second), results, strict=True):
        stored = sql(database, f"SELECT hash FROM public.chezhi_cards WHERE ref='{order}' ORDER BY position")
        assert stored.splitlines() == expected, "card position does not match issuance order"
    batch_ms = [elapsed for elapsed, _ in results]
    assert client.license("validate", key, "projection-fixture-device")["data"]["valid"]
    print(f"M12_PROJECTION_WRITE_SAMPLE phase={ref} activate_ms={activate_ms} batch_ms={batch_ms}")


def issue(database, scratch, password, ref, require_offline_lock=False, check_rollback=False,
          projection=False, expect_projection_healthy=True):
    service, diagnostics = port(), port()
    host = f"localhost:{service}"
    tls = ssl.create_default_context(cafile=str(scratch / "tls.pem"))
    client = Client(service, host, tls)
    diag = Client(diagnostics, f"127.0.0.1:{diagnostics}")
    env = db_env(database, RUNTIME) | {
        "CHEZHI_MODE": "server",
        "CHEZHI_LISTEN": f"127.0.0.1:{service}",
        "CHEZHI_PUBLIC_ORIGIN": "https://" + host,
        "CHEZHI_DIAGNOSTICS": f"127.0.0.1:{diagnostics}",
        "CHEZHI_CSRF_KEY_FILE": str(scratch / "csrf"),
        "CHEZHI_TLS_CERT": str(scratch / "tls.pem"),
        "CHEZHI_TLS_KEY": str(scratch / "tls-key.pem"),
        "CHEZHI_DASHBOARD_PROJECTION": "v1" if projection else "",
    }
    with instance(BINARY, env, diag):
        if require_offline_lock:
            result = subprocess.run([BINARY, "db-projection-install", database, RUNTIME],
                                    env=db_env(database, "postgres"), text=True, capture_output=True, timeout=10)
            assert result.returncode != 0 and "requires every server instance to stop" in result.stderr
            assert sql(database, "SELECT to_regnamespace('chezhi_perf_projection') IS NULL") == "t"
        cookie = client.login("admin", password)
        expected = 200 if expect_projection_healthy else 503
        assert client.page("/?view=overview", cookie)[0] == expected
        assert client.page("/?view=orders", cookie)[0] == expected
        status, _, metrics = diag.request("/metrics")
        assert status == 200
        if projection:
            assert f"chezhi_dashboard_projection_healthy {int(expect_projection_healthy)}" in metrics.splitlines()
        else:
            assert "chezhi_dashboard_projection_healthy" not in metrics
        key = client.issue(cookie, ref)
        assert key
        if not expect_projection_healthy:
            assert client.page("/?view=cards", cookie)[0] == 200
            assert client.license("activate", key, "projection-fixture-device")["data"]["valid"]
            return
        peer_port, peer_diagnostics = port(), port()
        peer = Client(peer_port, host, tls)
        peer_diag = Client(peer_diagnostics, f"127.0.0.1:{peer_diagnostics}")
        peer_env = env | {"CHEZHI_LISTEN": f"127.0.0.1:{peer_port}",
                          "CHEZHI_DIAGNOSTICS": f"127.0.0.1:{peer_diagnostics}"}
        with instance(BINARY, peer_env, peer_diag):
            exercise_writes(database, client, peer, cookie, ref, key)
        if check_rollback:
            sql(database, "ALTER TABLE public.chezhi_audit ADD CONSTRAINT m12_reject_issue CHECK (action<>'issue') NOT VALID")
            try:
                csrf = client.csrf("/?view=issue", cookie)
                status, rendered = batch_issue(client, cookie, csrf, "m12-rejected-batch")
                assert status == 200 and not rendered
                assert sql(database, "SELECT count(*) FROM public.chezhi_orders WHERE ref='m12-rejected-batch'") == "0"
                assert sql(database, "SELECT count(*) FROM public.chezhi_cards WHERE ref='m12-rejected-batch'") == "0"
                assert sql(database, "SELECT chezhi_perf_projection.matches_source()") == "t"
            finally:
                sql(database, "ALTER TABLE public.chezhi_audit DROP CONSTRAINT m12_reject_issue")


def main():
    assert os.environ.get("M10_CONTAINER_FIXTURE") == "1" and os.getuid() != 0
    assert Path(os.environ["PGHOST"]).is_absolute()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        scratch = Path(directory)
        password = "fixture-" + secrets.token_hex(20)
        owner = scratch / "owner"
        owner.write_text(password)
        (scratch / "csrf").write_text(secrets.token_hex(32))
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", scratch / "tls-key.pem", "-out", scratch / "tls.pem", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", capture_output=True)
        run("createdb", SOURCE)
        sql(SOURCE, f"CREATE ROLE {RUNTIME} LOGIN")
        cmd(SOURCE, "postgres", "db-init")
        cmd(SOURCE, "postgres", "db-set-mode", SOURCE, "server")
        cmd(SOURCE, "postgres", "db-owner-init", CHEZHI_OWNER_PASSWORD_FILE=str(owner))
        owner.unlink()

        grants = (ROOT / "migration/postgres_runtime_grants.sql").read_text()
        sql(SOURCE, grants)
        verify(SOURCE)
        issue(SOURCE, scratch, password, "m12-before-projection", require_offline_lock=True)
        # Synthetic ledger row for data-retention tests, not a signed grant.
        sql(SOURCE, """INSERT INTO chezhi_offline_activation.issuance
            (deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
            SELECT repeat('a',64),repeat('b',64),repeat('c',64),id,repeat('d',64),2,
                   1800000000,1800003600,repeat('e',64),'admin'
            FROM public.chezhi_cards ORDER BY position LIMIT 1""")
        sql(SOURCE, """INSERT INTO chezhi_offline_activation.issuance
            (deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
            SELECT repeat('a',64),repeat('f',64),repeat('c',64),id,repeat('d',64),2,
                   1800000000,1800086400,repeat('e',64),'automatic'
            FROM public.chezhi_cards ORDER BY position LIMIT 1""")
        assert sql(SOURCE, "SELECT count(*) FROM chezhi_offline_activation.issuance") == "2"
        before = business_rows(SOURCE)
        cmd(SOURCE, "postgres", "db-projection-install", SOURCE, RUNTIME)
        assert business_rows(SOURCE) == before
        assert sql(SOURCE, "SELECT max(version) FROM public.chezhi_schema") == "11"
        verify(SOURCE)
        issue(SOURCE, scratch, password, "m12-after-projection", check_rollback=True)
        assert sql(SOURCE, "SELECT chezhi_perf_projection.matches_source()") == "t"
        cmd(SOURCE, RUNTIME, "db-check", "--projection")

        dump = scratch / "database.dump"
        run("pg_dump", "-w", "--serializable-deferrable", "-Fc", "--no-owner", "--no-acl", "-f", dump, SOURCE)
        run("createdb", RESTORED)
        run("pg_restore", "-w", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl", "-d", RESTORED, dump)
        assert business_rows(RESTORED) == business_rows(SOURCE)
        assert sql(RESTORED, "SELECT chezhi_perf_projection.matches_source()") == "t"
        cmd(RESTORED, "postgres", "db-recover-security", RESTORED)
        sql(RESTORED, grants)
        verify(RESTORED)
        cmd(RESTORED, "postgres", "db-projection-rebuild", RESTORED, RUNTIME)
        cmd(RESTORED, RUNTIME, "db-check", "--projection")
        issue(RESTORED, scratch, password, "m12-after-restore", projection=True)
        assert sql(RESTORED, "SELECT chezhi_perf_projection.matches_source()") == "t"
        sql(RESTORED, """UPDATE chezhi_perf_projection.status SET n=n+1 WHERE (shard,kind,expiry)=(
            SELECT shard,kind,expiry FROM chezhi_perf_projection.status WHERE n>0 ORDER BY shard,kind,expiry LIMIT 1);""")
        drift = subprocess.run([BINARY, "db-check", "--projection"], env=db_env(RESTORED, RUNTIME),
                               text=True, capture_output=True, timeout=10)
        assert drift.returncode != 0 and "dashboard projection is unavailable or out of sync" in drift.stderr
        issue(RESTORED, scratch, password, "m12-while-drifted", projection=True, expect_projection_healthy=False)
        cmd(RESTORED, "postgres", "db-projection-rebuild", RESTORED, RUNTIME)
        cmd(RESTORED, RUNTIME, "db-check", "--projection")
        assert sql(SOURCE, "SELECT count(*) FROM public.chezhi_orders") == "6"
        assert sql(SOURCE, "SELECT count(*) FROM public.chezhi_cards") == "402"
        assert sql(RESTORED, "SELECT count(*) FROM public.chezhi_orders") == "10"
        assert sql(RESTORED, "SELECT count(*) FROM public.chezhi_cards") == "604"
        before = business_rows(RESTORED)
        cmd(RESTORED, "postgres", "db-projection-disable", RESTORED, RUNTIME)
        assert business_rows(RESTORED) == before
        disabled = subprocess.run([BINARY, "db-check", "--projection"], env=db_env(RESTORED, RUNTIME),
                                  text=True, capture_output=True, timeout=10)
        assert disabled.returncode != 0 and "dashboard projection is unavailable or out of sync" in disabled.stderr
        issue(RESTORED, scratch, password, "m12-after-disable")
        assert sql(RESTORED, "SELECT chezhi_perf_projection.matches_source()") == "f"
        cmd(RESTORED, "postgres", "db-projection-rebuild", RESTORED, RUNTIME)
        cmd(RESTORED, RUNTIME, "db-check", "--projection")
    print("M12_PROJECTION_V11_COMPATIBILITY_PASS offline_gate=pass legacy_issue=pass logical_restore=pass drift_isolated=pass trigger_rollback=pass")


if __name__ == "__main__":
    main()
