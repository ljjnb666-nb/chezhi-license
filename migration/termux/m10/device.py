"""Termux adapter for the reviewed CheZhi process and database layout."""
import contextlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from protocol import BINARIES, Hold, MAX_ARCHIVE, atomic, lease, private_dir, read_file, sha, sync_directory, verified_release

PREFIX = Path("/data/data/com.termux/files/usr")
HOMES = {Path("/data/data/com.termux/files/home"), Path("/data/user/0/com.termux/files/home")}
M9 = "0e27ece36bad0ce56af81cf96ecc973fa341d85a"
M9_SERVER = "bf4d15532b6ae6174a8c622960d4ddb028399e6173fec0d00c9f46f221cc3028"
M9_ADMIN = "b2e3010dce417408b505448600d274f9791e4a6ca6c0c5f338ebfa3b6f1715d5"
PORTS = (18443, 18444, 18445, 18446, 18447, 18448, 55439)
REQUIRED = ("bash", "openssl", "curl", "pg_dump", "pg_restore", "psql", "pg_ctl", "pg_isready", "initdb", "createdb", "runsv", "sv", "svlogd", "flock", "age")


class Device:
    def __init__(self, home, root):
        self.home, self.root = home, root
        self.source = home / ".chezhi-license-staging"
        self.admin = home / ".chezhi-admin-gateway"
        self.license_tunnel = home / ".cloudflared/chezhi-m84/managed-v1"
        self.gateway = home / ".chezhi-gateway-local-v2"
        self.m9 = home / ".chezhi-m9"
        self.r2 = home / ".chezhi-r2"
        self.boot = home / ".termux/boot"
        self.m4 = self.source / "managed-v1"
        self.termux = Path(__file__).resolve().parent.parent
        self.ctl = self.m4 / "code/supervisor.sh"
        self.env = {"HOME": str(home), "PREFIX": str(PREFIX), "PATH": str(PREFIX / "bin") + ":/system/bin", "LC_ALL": "C.UTF-8"}

    def command(self, name, *args, ok=True, timeout=35, env=None, tty=False):
        command = PREFIX / "bin" / name if isinstance(name, str) else name
        try:
            done = subprocess.run([str(command), *map(str, args)], env=self.env if env is None else env,
                                  stdin=None if tty else subprocess.DEVNULL, stdout=None if tty else subprocess.PIPE,
                                  stderr=None if tty else subprocess.DEVNULL, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise Hold("local_command_timeout") from error
        if ok and done.returncode:
            raise Hold("required_local_command_failed")
        return done

    def assert_environment(self):
        if self.home not in HOMES or Path.home() != self.home or os.getuid() == 0 or platform.machine() != "aarch64":
            raise Hold("termux_arm64_required")
        api = self.api()
        if api is None or api < 29:
            raise Hold("unsupported_android_api")
        if shutil.disk_usage(self.home).free < 1024**3:
            raise Hold("insufficient_space")

    def api(self):
        tool = Path("/system/bin/getprop")
        if not tool.exists():
            return None
        value = self.command(tool, "ro.build.version.sdk", ok=False).stdout.strip()
        return int(value) if value.isdigit() else None

    def detect(self):
        return {"architecture": platform.machine(), "api": self.api(), "termux": self.home in HOMES,
                "free_bytes": shutil.disk_usage(self.home).free, "existing_source": self.source.exists(),
                "gateway": self.gateway.exists(), "admin_gateway": self.admin.exists(), "postgres_major": self.pg_major(),
                "listening": {str(port): self.listening(port) for port in PORTS},
                "dependency_missing": [name for name in REQUIRED if not (PREFIX / "bin" / name).is_file()],
                "tunnel_readiness": {str(p): self.connector(p) for p in (18446, 18448)}}

    def pg_major(self):
        try:
            value = read_file(self.source / "pgdata/PG_VERSION", 32).strip()
            return int(value) if value.isdigit() else None
        except FileNotFoundError:
            return None

    def compatible_database(self, version=18):
        private_dir(self.source)
        private_dir(self.source / "pgdata")
        tool = self.command("pg_ctl", "--version").stdout
        if not re.search(rb"PostgreSQL\) " + str(version).encode() + rb"\.", tool) or self.pg_major() != version:
            raise Hold("postgres_major_incompatible")

    @staticmethod
    def listening(port):
        with socket.socket() as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", port)) == 0

    def assert_new(self):
        if any(p.exists() or p.is_symlink() for p in (self.source, self.admin, self.gateway, self.m9, self.r2,
                                                       self.home / ".chezhi-gateway-local-v1")) or any(self.listening(p) for p in PORTS):
            raise Hold("not_a_new_device")
        if not os.isatty(0):
            raise Hold("local_interactive_terminal_required")

    def intake(self, target):
        inbox = private_dir(self.root / "inbox")
        result = private_dir(target / "intake", create=True)
        for name, limit in (("manifest.json", 16384), ("manifest.sig", 64), ("bundle.zip", MAX_ARCHIVE)):
            atomic(result / name, read_file(inbox / name, limit))
        return result

    def verify(self, source, target):
        key = read_file(self.root / "release-ed25519.pub", 16384)
        meta, payload = verified_release(key, read_file(source / "manifest.json", 16384),
                                         read_file(source / "manifest.sig", 64), read_file(source / "bundle.zip", MAX_ARCHIVE),
                                         PREFIX / "bin/openssl", self.env)
        staged = private_dir(target / "staged", create=True)
        for name in BINARIES:
            atomic(staged / name, payload[name], 0o700)
        return {key: meta[key] for key in ("commit", "sequence", "postgres", "files")} | {"ceiling": meta["sequence"]}, staged

    def tools(self):
        missing = [name for name in REQUIRED if not (PREFIX / "bin" / name).is_file()]
        if missing:
            self.command("pkg", "install", "-y", "postgresql", "openssl", "curl", "runit", "util-linux", "age",
                         timeout=600)
        reported = self.command("pg_ctl", "--version").stdout
        if b"(PostgreSQL) 18." not in reported:
            raise Hold("postgres_major_incompatible")

    def initialize(self, staged, version):
        self.assert_new()
        self.tools()
        self.validate_payload(staged, version)
        self.command("bash", self.termux / "staging.sh", "init", staged / "chezhi-server",
                     version["files"]["chezhi-server"], tty=True, timeout=900)

    def checked_source(self, version):
        private_dir(self.source)
        if read_file(self.source / "initialized", 60).strip() != b"loopback-staging-v1":
            raise Hold("database_initialization_incomplete")
        self.compatible_database(version["postgres"])
        value = version["files"]["chezhi-server"]
        if self.hash(self.source / "chezhi-server") != value or read_file(self.source / "binary-sha256", 128).strip() != value.encode():
            raise Hold("source_binary_pair_mismatch")

    def configure_new(self, staged, version):
        self.checked_source(version)
        if not self.m4.exists():
            self.command("bash", self.termux / "supervisor.sh", "install")
        elif read_file(self.m4 / "installed", 50).strip() != b"managed-v1":
            raise Hold("controller_installation_incomplete")
        ctl = private_dir(staged / "gateway", create=True)
        file = "chezhi-gateway-android-arm64"
        items = {file: read_file(staged / file, MAX_ARCHIVE), "gateway-service.sh": (self.termux / "gateway-service.sh").read_bytes()}
        for name, data in items.items():
            atomic(ctl / name, data, 0o700)
        atomic(ctl / "SHA256SUMS", "".join(f"{sha(data)}  {name}\n" for name, data in items.items()).encode())
        if not self.gateway.exists():
            self.command("bash", ctl / "gateway-service.sh", "install")
        private_dir(self.gateway)
        if read_file(self.gateway / "installed", 60).strip() != b"gateway-local-v2" or self.hash(self.gateway / "code" / file) != version["files"][file]:
            raise Hold("gateway_installation_incomplete")
        creds = private_dir(self.gateway / "credentials")
        tls = staged / "gateway-tls"
        if not tls.exists():
            self.command("bash", self.termux / "stage-loopback-tls.sh", tls)
        for name in ("tls-cert", "tls-key"):
            data = read_file(tls / name, 16384)
            try:
                if read_file(creds / name, 16384) != data:
                    raise Hold("existing_gateway_tls_differed")
            except FileNotFoundError:
                atomic(creds / name, data)
        m9 = private_dir(self.m9, create=True)
        for name in ("collect.py", "opsctl.py"):
            self.put_if_missing(m9 / name, (self.termux / "m9" / name).read_bytes(), 0o700)
        monitor = private_dir(m9 / "service", create=True)
        logs = private_dir(m9 / "log", create=True)
        log_service = private_dir(monitor / "log", create=True)
        self.put_if_missing(monitor / "run", f"#!{PREFIX}/bin/sh\nexec {PREFIX}/bin/python3 {m9}/collect.py watch 2>&1\n".encode(), 0o700)
        self.put_if_missing(log_service / "run", f"#!{PREFIX}/bin/sh\nexec {PREFIX}/bin/svlogd -tt {logs}\n".encode(), 0o700)
        self.put_if_missing(logs / "config", b"s100000\nn4\n")
        self.put_if_missing(m9 / "deployment-version", (version["commit"] + "\n").encode())

    @staticmethod
    def put_if_missing(path, data, mode=0o600):
        try:
            if read_file(path, MAX_ARCHIVE) != data:
                raise Hold("existing_configuration_differed")
        except FileNotFoundError:
            atomic(path, data, mode)

    def detached(self, code, *args):
        subprocess.Popen([str(PREFIX / "bin/bash"), str(code), *args], env=self.env, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)

    def start_new(self):
        self.start_source()
        if not self.listening(18445):
            self.detached(self.gateway / "code/gateway-service.sh", "start")
        monitor = self.m9 / "service"
        if self.command("sv", "status", monitor, ok=False).returncode:
            subprocess.Popen([str(PREFIX / "bin/runsv"), str(monitor)], env=self.env, start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)

    def start_source(self):
        if not self.listening(18443):
            self.detached(self.ctl, "start")

    def accept_new(self, version):
        for _ in range(30):
            if self.source_ready() and self.gateway_ready():
                self.command("bash", self.ctl, "backup-now", timeout=120)
                try:
                    snapshot = json.loads(read_file(self.m9 / "snapshot.json", 1024 * 1024))
                except FileNotFoundError:
                    snapshot = {}
                if snapshot.get("version") == version["commit"] and self.command("sv", "status", self.m9 / "service", ok=False).stdout.startswith(b"run:"):
                    return
            time.sleep(1)
        raise Hold("fresh_readiness_failed")

    @staticmethod
    def hash(path):
        return sha(read_file(path, MAX_ARCHIVE))

    def validate_payload(self, staged, version):
        private_dir(staged)
        for name in self.targets():
            expected = version["files"].get(name)
            if expected is not None and self.hash(staged / name) != expected:
                raise Hold("staged_binary_mismatch")

    def adopt(self, current):
        if current:
            self.validate_current(current)
            return current
        v2 = self.gateway / "code/chezhi-gateway-android-arm64"
        digest = self.hash(v2)
        if f"{digest}  {v2.name}" not in read_file(v2.parent / "SHA256SUMS", 8192).decode().splitlines():
            raise Hold("unknown_v2_gateway")
        version = dict(commit=M9, sequence=9, ceiling=9, postgres=18,
                       files={"chezhi-server": M9_SERVER, "admin-gateway": M9_ADMIN, v2.name: digest})
        self.validate_current(version)
        return version

    def validate_current(self, version):
        self.checked_source(version)
        if version["commit"] == M9 and not self.admin.exists():
            raise Hold("m9_management_layout_missing")
        if self.admin.exists() and self.hash(self.admin / "admin-gateway") != version["files"].get("admin-gateway"):
            raise Hold("unrecognized_admin_gateway")
        if self.hash(self.gateway / "code/chezhi-gateway-android-arm64") != version["files"]["chezhi-gateway-android-arm64"]:
            raise Hold("v2_gateway_mismatch")
        if read_file(self.m4 / "installed", 50).strip() != b"managed-v1" or not self.source_ready() or not self.gateway_ready():
            raise Hold("existing_deployment_unhealthy")

    @staticmethod
    def http(code, url, ca=None, headers=None):
        request = urllib.request.Request(url, headers=headers or {})
        ctx = ssl.create_default_context(cafile=str(ca)) if ca else None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        try:
            response = opener.open(request, timeout=4)
        except urllib.error.HTTPError as e:
            response = e
        except (OSError, urllib.error.URLError):
            return False
        with response:
            return response.status == code

    def connector(self, port):
        return self.http(200, f"http://127.0.0.1:{port}/ready")

    def source_ready(self):
        ca = self.admin / "source-ca.pem" if self.admin.exists() else self.source / "tls-cert"
        return self.http(200, "https://127.0.0.1:18443/readyz", ca)

    def gateway_ready(self):
        host = "license.example.invalid"
        ca = self.home / "chezhi-m84-private-access/gateway-ca.pem"
        if not ca.exists():
            return self.http(405, "https://127.0.0.1:18445/api/v2/licenses/challenge",
                             self.gateway / "credentials/tls-cert", {"Host": host})
        return self.command("curl", "--noproxy", "*", "--max-time", "4", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                            "--cacert", ca, "--resolve", f"{host}:18445:127.0.0.1", "-H", f"Host: {host}",
                            f"https://{host}:18445/api/v2/licenses/challenge", ok=False).stdout == b"405"

    def admin_ready(self):
        return self.command("curl", "--noproxy", "*", "--max-time", "4", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                            "--cacert", self.admin / "tls/ca.pem", "--resolve", "admin.082515.online:18447:127.0.0.1",
                            "-H", "Host: admin.082515.online", "https://admin.082515.online:18447/login", ok=False).stdout == b"403"

    def managed_public(self):
        return self.admin.exists() or self.license_tunnel.exists()

    def require_connectors(self):
        if not self.connector(18446) or not self.connector(18448):
            raise Hold("public_network_not_stable")

    def require_legacy_schema(self):
        # M10 cannot make a jointly consistent V12 database/vault backup or
        # coordinate a schema-changing rollback. Fail closed before mutation.
        env = self.env | {"PGPASSFILE": str(self.source / "pgpass")}
        result = self.command("psql", "-X", "-w", "-h", "127.0.0.1", "-p", "55439",
                              "-U", "chezhi_migrator", "-d", "chezhi", "-At",
                              "-v", "ON_ERROR_STOP=1", "-c",
                              "SELECT CASE WHEN coalesce(max(version),0) BETWEEN 1 AND 11 "
                              "AND count(*)=coalesce(max(version),0) "
                              "AND to_regnamespace('chezhi_card_recovery') IS NULL "
                              "THEN 'legacy' ELSE 'hold' END FROM public.chezhi_schema",
                              env=env)
        if result.stdout.strip() != b"legacy":
            raise Hold("v12_requires_coordinated_maintenance")

    def preupgrade(self):
        self.compatible_database()
        self.require_legacy_schema()
        if self.managed_public():
            for check in range(4):
                self.require_connectors()
                if check < 3:
                    time.sleep(10)

    def check_candidate_schema(self, staged, version):
        # Program-only upgrades and rollbacks must never apply a migration
        # implicitly. Run the authenticated candidate's read-only check
        # while the old service is still available.
        self.validate_payload(staged, version)
        result = self.command(staged / "chezhi-server", "db-check", "--migrator",
                              ok=False, timeout=135,
                              env=self.env | {"CHEZHI_DATABASE_URL_FILE": str(self.source / "migration-url")})
        if result.returncode:
            raise Hold("candidate_schema_incompatible_requires_maintenance")

    def check_before_stop(self, target):
        self.compatible_database()
        self.require_legacy_schema()
        if self.managed_public():
            self.require_connectors()
        expected = self.layout(target)["boot"]
        if {path.name for path in self.checked_boot_paths(expected)} != set(expected):
            raise Hold("unexpected_boot_entry")

    def backup_and_restore(self, target):
        self.compatible_database()
        self.require_legacy_schema()
        private_dir(target)
        backup = target / "backup"
        if backup.exists() or backup.is_symlink():
            raise Hold("unexpected_backup_collision")
        recipient = self.root / "backup-recipient"
        value = None
        if recipient.exists() or recipient.is_symlink():
            value = read_file(recipient, 200).strip().decode("ascii")
            if not re.fullmatch(r"age1[0-9a-z]{58}", value):
                raise Hold("invalid_backup_recipient")
        env = self.env | {"PGPASSFILE": str(self.source / "pgpass")}
        with tempfile.TemporaryDirectory(prefix=".backup-staging-", dir=target) as folder:
            staging = Path(folder)
            dump = staging / "database.dump"
            self.command("pg_dump", "-w", "-h", "127.0.0.1", "-p", "55439", "-U", "chezhi_migrator", "-d", "chezhi",
                         "--serializable-deferrable", "-Fc", "--no-owner", "--no-acl",
                         "--exclude-table-data=chezhi_card_recovery.sealed", "-f", dump, timeout=300, env=env)
            # Defense in depth if schema state changed after preflight.
            toc = self.command("pg_restore", "--list", dump, timeout=60).stdout
            if re.search(rb"\bTABLE(?: DATA)?\s+chezhi_card_recovery\s+", toc):
                raise Hold("v12_requires_coordinated_maintenance")
            digest = sha(read_file(dump, MAX_ARCHIVE))
            tables = self.restore_dump(dump)
            if value:
                ciphertext = staging / "database.dump.age"
                self.command("age", "-r", value, "-o", ciphertext, dump, timeout=120)
                encrypted_digest = self.hash(ciphertext)
            atomic(staging / "database.sha256", (digest + "\n").encode())
            archives = [dump]
            if value:
                atomic(staging / "ciphertext.sha256", (encrypted_digest + "\n").encode())
                archives.append(ciphertext)
            for archive in archives:
                with archive.open("rb") as file:
                    os.fsync(file.fileno())
            sync_directory(staging)
            # Publish the verified archive and its checksums together.
            if backup.exists() or backup.is_symlink():
                raise Hold("unexpected_backup_collision")
            os.rename(staging, backup)
            sync_directory(target)
        return {"restore": "pass", "tables": tables, "sha256": digest, "encrypted_copy_staged": bool(value)}

    def restore_dump(self, dump):
        # A short private socket path avoids Android's UNIX-domain path limit.
        scope = Path(tempfile.mkdtemp(prefix=".m10r-", dir=self.home))
        try:
            pg = scope / "pg"
            self.command("initdb", "-D", pg, "-U", "m10_restore", "--auth-local=trust", "--auth-host=scram-sha-256",
                         "--encoding=UTF8", "--no-locale", timeout=100)
            conf = pg / "postgresql.conf"
            with conf.open("a") as f:
                f.write(f"\nlisten_addresses = ''\nport = 55449\nunix_socket_directories = '{scope}'\nunix_socket_permissions = 0700\n")
            try:
                self.command("pg_ctl", "-D", pg, "-l", scope / "log", "-w", "start", timeout=45)
                conn = ("-h", scope, "-p", "55449", "-U", "m10_restore")
                self.command("createdb", *conn, "m10_verify")
                self.command("pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl", *conn,
                             "-d", "m10_verify", dump, timeout=300)
                before, after = scope / "expected.sql", scope / "actual.sql"
                self.command("pg_restore", "--data-only", "--no-owner", "--no-acl", "-f", before, dump, timeout=120)
                self.command("pg_dump", *conn, "-d", "m10_verify", "--data-only", "--no-owner", "--no-acl", "-f", after, timeout=120)
                expected = dump_contents(read_file(before, MAX_ARCHIVE))
                actual = dump_contents(read_file(after, MAX_ARCHIVE))
                required = {b"'public.chezhi_cards_position_seq'", b"'public.chezhi_audit_position_seq'"}
                tables, sequences = expected
                public_tables = sum(b"." not in name for name in tables)
                if public_tables < 12 or expected != actual or not required.issubset(sequences):
                    raise Hold("isolated_restore_data_mismatch")
                return len(tables)
            finally:
                if (pg / "postmaster.pid").exists():
                    self.command("pg_ctl", "-D", pg, "-m", "fast", "-w", "stop", timeout=45)
        finally:
            if not (scope / "pg/postmaster.pid").exists():
                shutil.rmtree(scope)

    def targets(self):
        result = {"chezhi-server": self.source / "chezhi-server"}
        if self.admin.exists():
            result["admin-gateway"] = self.admin / "admin-gateway"
        return result

    def boot_paths(self):
        return [self.boot / name for name in ("90-chezhi-staging", "95-chezhi-admin")]

    def capture_identity(self):
        pg = read_file(self.source / "pgdata/postmaster.pid", 4096).splitlines()[0]
        paths = [self.license_tunnel / "service", self.admin / "services/connector"]
        identities = []
        if self.admin.exists():
            for path in paths:
                line = self.command("sv", "status", path).stdout.split(b";", 1)[0]
                pid = re.search(rb"^run: .*?: \(pid ([0-9]+)\)", line)
                if not pid:
                    raise Hold("connector_identity_missing")
                identities.append(process_start(pid[1]))
        exe = os.fsencode(self.gateway / "code/chezhi-gateway-android-arm64")
        processes = []
        for p in Path("/proc").iterdir():
            if not p.name.isascii() or not p.name.isdecimal():
                continue
            try:
                if (p / "cmdline").read_bytes().split(b"\0", 1)[0] == exe:
                    processes.append(process_start(p.name.encode()))
            except (OSError, IndexError):
                continue
        if len(processes) != 1:
            raise Hold("v2_process_identity_missing")
        return [process_start(pg), *identities, processes[0]]

    def save_previous(self, target, old):
        saved = private_dir(target / "previous", create=True)
        for name, path in self.targets().items():
            data = read_file(path, MAX_ARCHIVE)
            if sha(data) != old["files"][name]:
                raise Hold("old_binary_mismatch")
            atomic(saved / name, data, 0o700)
        boot = {}
        for path in self.boot_paths():
            if path.exists() or path.is_symlink():
                data = read_file(path, 8192)
                boot[path.name] = sha(data)
                atomic(saved / path.name, data, 0o700)
        atomic(saved / "layout.json", json.dumps({"boot": boot, "identities": self.capture_identity()}).encode())

    def layout(self, target):
        return json.loads(read_file(target / "previous/layout.json", 8192))

    def checked_boot_paths(self, expected):
        paths = []
        for path in self.boot_paths():
            if path.exists() or path.is_symlink():
                if sha(read_file(path, 8192)) != expected.get(path.name):
                    raise Hold("unexpected_boot_entry")
                paths.append(path)
        return paths

    @contextlib.contextmanager
    def swap_lock(self):
        with contextlib.ExitStack() as stack:
            # opsctl can invoke a connector operation, so reserve its entry
            # point before taking either R2 connector lock.
            if self.m9.exists() or self.m9.is_symlink():
                private_dir(self.m9)
                stack.enter_context(lease(self.m9 / "operations.lock", create=True))
            for root in (self.license_tunnel, self.admin):
                if root.exists():
                    stack.enter_context(lease(root / "operation.lock"))
            yield

    def stop_for_swap(self, target):
        expected = self.layout(target)["boot"]
        # Validate the full set before removing any boot hook. Missing hooks
        # are valid on recovery when the earlier stop already removed them.
        for path in self.checked_boot_paths(expected):
            path.unlink()
            sync_directory(path.parent)
        if self.admin.exists():
            self.command("sv", "-w", "12", "down", self.admin / "services/gateway", timeout=18)
        if self.listening(18443) or self.command("sv", "status", self.m4 / "service", ok=False).returncode == 0:
            self.command("bash", self.ctl, "stop", timeout=160)
        if self.listening(18443) or self.listening(18447):
            raise Hold("unexpected_live_listener")
        for name in ("service", "health", "backup"):
            if self.command("sv", "status", self.m4 / name, ok=False).returncode == 0:
                raise Hold("m4_supervisor_still_running")

    def replace(self, target, staged, new, old, recovering):
        if new["files"]["chezhi-gateway-android-arm64"] != old["files"]["chezhi-gateway-android-arm64"]:
            raise Hold("v2_change_requires_separate_review")
        with contextlib.ExitStack() as stack:
            for path in (self.m4 / "controller.lock", self.m4 / "control.lock", self.source / "service.lock"):
                stack.enter_context(lease(path))
            if self.listening(18443) or self.listening(18447) or any(p.exists() or p.is_symlink() for p in self.boot_paths()):
                raise Hold("not_exclusive_for_swap")
            allowed = (new, old) if recovering else (old,)
            files = self.targets()
            data = {name: read_file(staged / name, MAX_ARCHIVE) for name in files}
            for name, path in files.items():
                if sha(data[name]) != new["files"][name] or self.hash(path) not in {v["files"][name] for v in allowed}:
                    raise Hold("unknown_binary_pair")
            stamp = self.source / "binary-sha256"
            if read_file(stamp, 128).strip().decode() not in {v["files"]["chezhi-server"] for v in allowed}:
                raise Hold("unknown_digest_file")
            for name, path in files.items():
                atomic(path, data[name], 0o700)
            atomic(stamp, (new["files"]["chezhi-server"] + "\n").encode())
            self.checked_source(new)
            if self.admin.exists() and self.hash(files["admin-gateway"]) != new["files"]["admin-gateway"]:
                raise Hold("admin_gateway_pair_mismatch")

    def start_after_swap(self, target):
        self.start_source()
        if self.admin.exists():
            self.command("sv", "-w", "12", "up", self.admin / "services/gateway", timeout=18)

    def accept_after_swap(self, target, version, recovering=False):
        for _ in range(30):
            if self.source_ready() and self.gateway_ready() and (not self.admin.exists() or self.admin_ready()):
                break
            time.sleep(1)
        else:
            raise Hold("post_switch_readiness_failed")
        self.validate_current(version)
        for role in ("migration", "runtime"):
            flag = "migrator" if role == "migration" else role
            self.command(self.source / "chezhi-server", "db-check", "--" + flag,
                         env=self.env | {"CHEZHI_DATABASE_URL_FILE": str(self.source / f"{role}-url")})
        if not recovering and self.capture_identity() != self.layout(target)["identities"]:
            raise Hold("unrelated_process_changed")
        if not recovering and self.admin.exists() and not (self.connector(18446) and self.connector(18448)):
            raise Hold("public_network_lost_during_switch")
        if self.m9.exists():
            atomic(self.m9 / "deployment-version", (version["commit"] + "\n").encode())

    def restore_boot(self, target):
        expected = self.layout(target)["boot"]
        existing = set(self.checked_boot_paths(expected))
        missing = {}
        # Verify every saved hook before publishing any restored hook.
        for path in self.boot_paths():
            if path.name in expected:
                data = read_file(target / "previous" / path.name, 8192)
                if sha(data) != expected[path.name]:
                    raise Hold("boot_backup_mismatch")
                if path not in existing:
                    missing[path] = data
        for path, data in missing.items():
            atomic(path, data, 0o700)


def process_start(pid):
    if re.fullmatch(rb"[0-9]+", pid) is None:
        raise Hold("invalid_process_id")
    name = pid.decode()
    start = (Path("/proc") / name / "stat").read_text().rsplit(")", 1)[1].split()[19]
    return f"{name}:{start}"


def dump_contents(data):
    tables, sequences, table = {}, {}, None
    for line in data.split(b"\n"):
        if table is None:
            match = re.fullmatch(rb"COPY (public|chezhi_perf_projection|chezhi_offline_activation)\.([a-z_0-9]+) \(.+\) FROM stdin;", line)
            if match:
                table = match[2] if match[1] == b"public" else match[1] + b"." + match[2]
                if table in tables:
                    raise Hold("duplicate_copy_archive_table")
                tables[table] = []
            elif line.startswith(b"COPY "):
                raise Hold("unrecognized_copy_archive_table")
            elif line.startswith(b"SELECT pg_catalog.setval("):
                state = re.fullmatch(rb"SELECT pg_catalog\.setval\(('(?:[^']|'')+'), (-?[0-9]+), (true|false)\);", line)
                if not state or state[1] in sequences:
                    raise Hold("invalid_archive_sequence")
                sequences[state[1]] = (int(state[2]), state[3] == b"true")
        elif line == rb"\.":
            tables[table].sort()
            table = None
        else:
            tables[table].append(line)
    if table is not None:
        raise Hold("incomplete_copy_archive")
    return tables, sequences


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
