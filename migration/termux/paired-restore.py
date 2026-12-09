#!/usr/bin/env python3
"""Restore an independently verified V12 pair into a fresh local PG18 cluster.

Linux/WSL, non-root, trusted native tools and independently verified server
binary. Use an encrypted private scratch filesystem. No input database URL,
TCP listener, production connection, receipt signer or backup deletion.
"""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("paired_retention", Path(__file__).with_name("paired-retention.py"))
retention = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retention)
t = retention.transfer
require = t.require
DB = "m14_verify"
ADMIN = "m14_restore"
RUNTIME = "chezhi_runtime"
SQL_LIMIT = 512 << 20

class RehearsalStageError(t.Hold):
    def __init__(self, stage):
        super().__init__("isolated rehearsal stage failed")
        self.stage = stage


def file_hash(path, limit):
    with t.input_file(path, limit) as (stream, _):
        return t.hash_stream(stream)

def sql_limit():
    resource.setrlimit(resource.RLIMIT_FSIZE, (SQL_LIMIT, SQL_LIMIT))

def contents(path):
    """Compare COPY rows as multisets and exact sequence state before rebind."""
    tables, sequences = {}, {}
    active = None
    rows = 0
    with t.input_file(path, SQL_LIMIT) as (stream, _):
        while True:
            line = stream.readline((4 << 20) + 1)
            if not line:
                break
            require(len(line) <= (4 << 20))
            line = line.rstrip(b"\n")
            if active is not None:
                if line == rb"\.":
                    tables[active].sort()
                    active = None
                else:
                    rows += 1
                    require(rows <= 2_000_000)
                    tables[active].append(hashlib.sha256(line).digest())
                continue
            if line.startswith(b"COPY "):
                match = re.fullmatch(rb"COPY ((?:public|chezhi_perf_projection|chezhi_offline_activation|chezhi_card_recovery)\.[a-z_0-9]+) (\(.+\)) FROM stdin;", line)
                require(match is not None)
                active = (match[1], match[2])
                require(active not in tables and not any(k[0] == active[0] for k in tables))
                tables[active] = []
            elif line.startswith(b"SELECT pg_catalog.setval("):
                match = re.fullmatch(rb"SELECT pg_catalog\.setval\(('(?:[^']|'')+'), (-?[0-9]+), (true|false)\);", line)
                require(match is not None and match[1] not in sequences)
                sequences[match[1]] = (int(match[2]), match[3])
    require(active is None)
    require({b"public.chezhi_cards", b"public.chezhi_orders", b"chezhi_card_recovery.expected",
             b"chezhi_card_recovery.policy"}.issubset({k[0] for k in tables}))
    require(not any(k[0] == b"chezhi_card_recovery.sealed" for k in tables))
    require({b"'public.chezhi_cards_position_seq'", b"'public.chezhi_audit_position_seq'"}.issubset(sequences))
    return tables, sequences, rows

def run_restore(pair_root, pair_id, expected, keyroot, binary, binary_sha, scratch, mode):
    stage = "preflight"
    require(os.geteuid() != 0 and sys.platform.startswith("linux"))
    require(mode in ("server", "test"))
    require(pair_root != scratch and keyroot != scratch and keyroot != pair_root)
    for folder in (pair_root, keyroot, scratch):
        t.private_dir(folder)
    t.digest_ok(expected)
    t.digest_ok(binary_sha)
    require(binary.is_absolute())
    info = binary.lstat()
    require(stat_regular_exec(info))
    with binary.open("rb") as stream:
        require(t.hash_stream(stream) == binary_sha)
    require(re.fullmatch(r"/[A-Za-z0-9/._-]+", str(scratch)) and len(os.fsencode(scratch)) <= 65)
    t.space(scratch, 2 << 30)
    source = pair_root / pair_id
    require(t.ID.fullmatch(pair_id))
    t.private_dir(source)
    require({p.name for p in source.iterdir()} == set(t.LIMITS) | {"manifest.json"})
    raw = retention.read_private(source / "manifest.json", 8192)
    meta = t.manifest(raw, pair_id, expected)
    active = keyroot / "active"
    require(len(retention.read_private(active, 32)) == 32)
    retained = []
    for path in sorted(keyroot.iterdir()):
        if path == active:
            continue
        require(re.fullmatch(r"retained-[0-9a-f]{32}", path.name))
        require(len(retention.read_private(path, 32)) == 32)
        retained.append(str(path))
    require(len(retained) <= 15 and all(os.pathsep not in x for x in retained))
    scope = Path(tempfile.mkdtemp(prefix="m14r-", dir=scratch))
    pg = scope / "pg"
    env = {"PATH": os.environ["PATH"], "HOME": str(scope), "LC_ALL": "C", "TZ": "UTC"}
    def run(*args, timeout=120, extra=None, stdout=None, limited=False):
        result = subprocess.run(list(map(str, args)), env=env | (extra or {}),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if stdout is None else stdout,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                                preexec_fn=sql_limit if limited else None)
        return result.stdout
    conn = ("-w", "-h", str(scope), "-p", "55449")
    def sql(statement, db=DB):
        return run("psql", "-X", *conn, "-U", ADMIN, "-d", db, "-At", "-v", "ON_ERROR_STOP=1", "-c", statement)
    def app(*args, role=ADMIN):
        dsn_path = scope / (role + ".url")
        if not dsn_path.exists():
            # Only the newly created private socket is ever used. No arbitrary
            # production DSN is accepted by the rehearsal entrypoint.
            url = "host=" + str(scope) + " port=55449 user=" + role + " dbname=" + DB + " sslmode=disable"
            with t.output_file(dsn_path) as dst:
                dst.write(url.encode())
        return run(binary, *args, extra={
            "CHEZHI_DATABASE_URL_FILE": str(dsn_path),
            "CHEZHI_MODE": mode,
            "CHEZHI_CARD_RECOVERY": "production" if mode == "server" else "development",
            "CHEZHI_CARD_RECOVERY_ACTIVE_FILE": str(active),
            "CHEZHI_CARD_RECOVERY_RETAINED_FILES": os.pathsep.join(retained),
        })
    try:
        stage = "copy_verified_pair"
        # Authenticate exact private copies before native restore; the source
        # directory is never mutated.
        for row in meta["files"]:
            with t.input_file(source / row["name"], t.LIMITS[row["name"]]) as (src, size):
                require(size == row["bytes"])
                with t.output_file(scope / row["name"]) as dst:
                    require(t.copy_exact(src, dst, size) == row["sha256"] and not src.read(1))
        stage = "native_tool_versions"
        for tool in ("initdb", "pg_ctl", "pg_restore", "pg_dump", "psql"):
            require(re.search(rb"\b18\.[0-9]+\b", run(tool, "--version")) is not None)
        stage = "initdb"
        run("initdb", "-D", pg, "-U", ADMIN, "--auth-local=trust", "--auth-host=trust",
            "--encoding=UTF8", "--no-locale", timeout=120)
        # Explicitly replace the generated HBA before the first start. Local
        # trust is restricted by the private socket directory; all TCP denied.
        (pg / "pg_hba.conf").write_text("local all all trust\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n", encoding="ascii")
        with (pg / "postgresql.conf").open("a") as config:
            config.write("\nlisten_addresses = ''\nport = 55449\nunix_socket_permissions = 0700\n"
                         + "unix_socket_directories = '" + str(scope) + "'\nmax_connections = 20\n")
        stage = "private_socket_start"
        run("pg_ctl", "-D", pg, "-l", scope / "postgres.log", "-w", "-t", "30", "start", timeout=45)
        require(sql("SHOW listen_addresses", "postgres").strip() == b"")
        require(int(sql("SHOW server_version_num", "postgres")) // 10000 == 18)
        run("createdb", *conn, "-U", ADMIN, DB)
        dump = scope / "database.dump"
        vault = scope / "vault.archive"
        # Verify native list, complete decode and absence of sealed TABLE DATA.
        # Use sanitized environment even for the native verifier.
        stage = "native_toc"
        toc = run("pg_restore", "--list", dump)
        require(len(toc) <= (2 << 20))
        counts = {}
        for line in toc.splitlines():
            parts = line.split()
            if len(parts) >= 7 and parts[3:5] == [b"TABLE", b"DATA"]:
                name = b".".join(parts[5:7])
                counts[name] = counts.get(name, 0) + 1
        require(counts.get(b"chezhi_card_recovery.sealed", 0) == 0)
        for name in (b"public.chezhi_cards", b"chezhi_card_recovery.expected", b"chezhi_card_recovery.policy"):
            require(counts.get(name) == 1)
        stage = "ordinary_restore"
        run("pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl",
            *conn, "-U", ADMIN, "-d", DB, dump, timeout=300)
        require(sql("SELECT mode FROM public.chezhi_deployment WHERE singleton").strip() == mode.encode())
        require(sql("SELECT count(*) FROM chezhi_card_recovery.sealed").strip() == b"0")
        expected_sql, actual_sql = scope / "expected.sql", scope / "actual.sql"
        stage = "ordinary_expected_sql"
        with t.output_file(expected_sql) as dst:
            # pg_restore requires an explicit output target when not using
            # --dbname. "-" selects stdout; retain our exclusive, size-limited
            # file descriptor instead of letting the tool create a file.
            run("pg_restore", "--data-only", "--no-owner", "--no-acl",
                "--exit-on-error", "-f", "-", dump, stdout=dst, limited=True)
        stage = "ordinary_actual_sql"
        with t.output_file(actual_sql) as dst:
            run("pg_dump", *conn, "-U", ADMIN, "-d", DB, "--data-only", "--no-owner", "--no-acl",
                "--exclude-table-data=chezhi_card_recovery.sealed", stdout=dst, limited=True)
        stage = "ordinary_expected_parse"
        before = contents(expected_sql)
        stage = "ordinary_actual_parse"
        after = contents(actual_sql)
        stage = "ordinary_table_inventory"
        require(before[0].keys() == after[0].keys())
        stage = "ordinary_row_equality"
        require(before[0] == after[0] and before[2] == after[2])
        stage = "ordinary_sequence_equality"
        require(before[1] == after[1])
        require(before == after)
        table_count, row_count = len(before[0]), before[2]
        del before, after
        expected_sql.unlink()
        actual_sql.unlink()
        stage = "deployment_rebind"
        app("db-recover-security", DB)
        stage = "runtime_grants"
        sql("CREATE ROLE chezhi_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
        migration = Path(__file__).resolve().parent.parent
        for grants in (migration / "postgres_runtime_grants.sql", migration / "card-reveal/runtime-grants-candidate.sql"):
            run("psql", "-X", *conn, "-U", ADMIN, "-d", DB, "-v", "ON_ERROR_STOP=1", "-f", grants)
        stage = "migrator_catalog"
        app("db-check", "--migrator")
        stage = "vault_restore"
        app("db-card-recovery-restore", DB, vault, meta["files"][1]["sha256"])
        stage = "vault_compare"
        app("db-card-recovery-verify-archive", DB, RUNTIME, vault, meta["files"][1]["sha256"])
        stage = "maintenance_status"
        result = app("db-card-recovery-status", DB, RUNTIME)
        require(b"CARD_RECOVERY_MAINTENANCE_STATUS V12_REGISTERED" in result)
        stage = "runtime_catalog"
        app("db-check", "--runtime", role=RUNTIME)
        evidence = {
            "schema": "chezhi.pair.rehearsal-evidence.v1",
            "pair_id": pair_id, "database": meta["database"], "manifest_sha256": expected,
            "server_binary_sha256": binary_sha, "postgres_major": 18,
            "ordinary_tables": table_count, "ordinary_rows": row_count,
            "verified_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "checks": {"native_database_restore": True, "ordinary_data_and_sequences_equal": True,
                       "deployment_identity_and_grants": True, "vault_restore_and_authentication": True,
                       "expected_inventory_equality": True},
            "pending": ["off_device_ciphertext_durable", "trusted_pair_digests_independent_custody",
                        "authorization_and_reveal", "independent_key_custody"],
            "full_recovery_receipt": False, "deletion_authorized": False,
        }
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        raise RehearsalStageError(stage) from exc
    finally:
        # Stop only our own fresh cluster. Never remove a live cluster or
        # claim success if cleanup is uncertain; preserve for local inspection.
        if (pg / "postmaster.pid").exists():
            run("pg_ctl", "-D", pg, "-m", "fast", "-w", "-t", "30", "stop", timeout=45)
        require(not (pg / "postmaster.pid").exists())
        shutil.rmtree(scope)
        t.sync_dir(scratch)
    return evidence

def stat_regular_exec(info):
    import stat
    return stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and not info.st_mode & 0o022

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair_root", type=Path)
    parser.add_argument("pair_id")
    parser.add_argument("trusted_manifest_sha256")
    parser.add_argument("recovery_key_directory", type=Path)
    parser.add_argument("reviewed_server_binary", type=Path)
    parser.add_argument("trusted_binary_sha256")
    parser.add_argument("private_scratch", type=Path)
    parser.add_argument("mode", choices=("server", "test"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        evidence = run_restore(args.pair_root, args.pair_id, args.trusted_manifest_sha256,
                               args.recovery_key_directory, args.reviewed_server_binary,
                               args.trusted_binary_sha256, args.private_scratch, args.mode)
        print(json.dumps(evidence, separators=(",", ":")))
    except RehearsalStageError as exc:
        print("PAIR_REHEARSAL_HOLD stage=" + exc.stage, file=sys.stderr)
        return 1
    except (t.Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("PAIR_REHEARSAL_HOLD stage=preflight_or_cleanup", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
