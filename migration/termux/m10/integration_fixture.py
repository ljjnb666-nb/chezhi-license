"""Linux isolation only: run the unmodified deployment adapters on real Go and PG18."""
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile
from unittest.mock import patch

from device import BINARIES, Device
from engine import Engine
from protocol import Hold, atomic, private_dir, sha


FIXTURE = Path("/m10-fixture")
HOME = Path("/data/data/com.termux/files/home")


class LinuxFixture(Device):
    sequence = 10
    reject = False

    def assert_environment(self):
        assert os.environ.get("M10_CONTAINER_FIXTURE") == "1" and self.home == HOME and os.getuid() != 0

    def intake(self, target):
        # Authentication of real Ed25519 and signed ARM64 metadata is a separate gate.
        return FIXTURE

    def verify(self, source, target):
        place = private_dir(target / "staged", create=True)
        hashes = {}
        for name in BINARIES:
            data = (source / name).read_bytes()
            if name == "chezhi-server" and self.sequence > 10:
                data += b"m10-isolated-elf-overlay-" + str(self.sequence).encode()
            atomic(place / name, data, 0o700)
            hashes[name] = sha(data)
        return dict(commit=f"{self.sequence:040x}", sequence=self.sequence, ceiling=self.sequence, postgres=18, files=hashes), place

    def accept_after_swap(self, target, version, recovering=False):
        super().accept_after_swap(target, version, recovering)
        if self.reject and not recovering:
            raise Hold("fixture_readiness_rejected")


def install_with_pty(engine):
    pid, fd = pty.fork()
    if pid == 0:
        try:
            assert engine.run("install", True)["sequence"] == 10
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    buffer, answered = bytearray(), False
    try:
        while True:
            try:
                line = os.read(fd, 4096)
            except OSError as error:
                if error.errno != 5:
                    raise
                break
            if not line:
                break
            buffer.extend(line)
            if not answered and b"New supervisor password" in buffer:
                os.write(fd, b"m10-isolated-ci-only-strong-password\n")
                answered = True
    finally:
        os.close(fd)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != 0:
        # Never copy the pseudo-terminal output to CI, even for a fixture.
        sys.stderr.write("fresh installation fixture failed; inspect structured journal\n")
        return False
    return answered


def verify_restore_rejects_sequence_drift(device, archive):
    command = device.command
    changed = False

    def drift(name, *args, **kwargs):
        nonlocal changed
        result = command(name, *args, **kwargs)
        if name == "pg_restore" and "-d" in args and args[args.index("-d") + 1] == "m10_verify":
            socket_path = Path(args[args.index("-h") + 1])
            assert socket_path.parent == HOME and socket_path.name.startswith(".m10r-")
            command("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", socket_path, "-p", "55449",
                    "-U", "m10_restore", "-d", "m10_verify", "-c",
                    "SELECT pg_catalog.setval('public.chezhi_cards_position_seq', last_value + 3, is_called) "
                    "FROM public.chezhi_cards_position_seq")
            changed = True
        return result

    with patch.object(device, "command", side_effect=drift):
        try:
            device.restore_dump(archive)
        except Hold as failure:
            assert changed and str(failure) == "isolated_restore_data_mismatch"
        else:
            raise AssertionError("restore accepted a changed sequence")
    print("M10_REAL_RESTORE_SEQUENCE_DRIFT_REJECTED", flush=True)


def verify_restore_rejects_missing_ledger(device, archive):
    command = device.command
    changed = False

    def drift(name, *args, **kwargs):
        nonlocal changed
        result = command(name, *args, **kwargs)
        if name == "pg_restore" and "-d" in args and args[args.index("-d") + 1] == "m10_verify":
            socket_path = Path(args[args.index("-h") + 1])
            assert socket_path.parent == HOME and socket_path.name.startswith(".m10r-")
            command("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", socket_path, "-p", "55449",
                    "-U", "m10_restore", "-d", "m10_verify", "-c",
                    "DROP TABLE chezhi_offline_activation.issuance")
            changed = True
        return result

    with patch.object(device, "command", side_effect=drift):
        try:
            device.restore_dump(archive)
        except Hold as failure:
            assert changed and str(failure) == "isolated_restore_data_mismatch"
        else:
            raise AssertionError("restore accepted a missing offline ledger")
    print("M10_REAL_RESTORE_OFFLINE_LEDGER_LOSS_REJECTED", flush=True)


def verify_encrypted_restore(engine, device, root):
    with tempfile.TemporaryDirectory(prefix=".age-fixture-", dir=HOME) as folder:
        identity = Path(folder) / "identity.txt"
        subprocess.run(["age-keygen", "-o", str(identity)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        recipient = subprocess.check_output(["age-keygen", "-y", str(identity)]).strip()
        atomic(root / "backup-recipient", recipient + b"\n")
        try:
            result = engine.run("restore-test", True)
            assert result["restore"] == "pass" and result["tables"] >= 12 and result["encrypted_copy_staged"]
            backup = root / engine.load()["id"] / "backup"
            assert {item.name for item in backup.iterdir()} == {
                "database.dump", "database.sha256", "database.dump.age", "ciphertext.sha256"}
            ciphertext = backup / "database.dump.age"
            assert device.hash(ciphertext) == (backup / "ciphertext.sha256").read_text().strip()
            recovered = Path(folder) / "database.dump"
            device.command("age", "-d", "-i", identity, "-o", recovered, ciphertext)
            assert device.hash(recovered) == result["sha256"] == (backup / "database.sha256").read_text().strip()
            assert device.restore_dump(recovered) == result["tables"]
            print("M10_AGE_ENCRYPTED_BACKUP_DECRYPT_AND_RESTORE_OK", flush=True)
            verify_restore_rejects_sequence_drift(device, recovered)
            verify_restore_rejects_missing_ledger(device, recovered)
        finally:
            (root / "backup-recipient").unlink()


def main():
    os.umask(0o077)
    os.environ["HOME"] = str(HOME)
    root = HOME / ".chezhi-m10"
    device = LinuxFixture(HOME, root)
    device.env["PATH"] += ":/usr/bin:/bin"
    engine = Engine(root, device, lambda e: print(e["operation"], e["state"], e.get("code", ""), flush=True))
    try:
        assert install_with_pty(engine)
        assert device.source_ready() and device.gateway_ready()
        assert engine.run("adopt", True)["sequence"] == 10
        verify_encrypted_restore(engine, device, root)
        device.sequence = 11
        before = (device.source / "pgdata/PG_VERSION").read_bytes()
        identity = device.capture_identity()
        assert engine.run("upgrade", True)["sequence"] == 11
        assert device.capture_identity() == identity
        assert engine.run("upgrade", True)["sequence"] == 11
        env = device.env | {"PGPASSFILE": str(device.source / "pgpass")}
        conn = ("-X", "-w", "-h", "127.0.0.1", "-p", "55439", "-U", "chezhi_migrator", "-d", "chezhi", "-At", "-c")
        device.command("psql", *conn, "CREATE TABLE m10_fixture_data (record text); INSERT INTO m10_fixture_data VALUES ('written after upgrade')", env=env)
        device.sequence, device.reject = 12, True
        assert engine.run("upgrade", True)["disposition"] == "rolled_back"
        assert engine.installed()["sequence"] == 11
        device.reject = False
        assert engine.run("rollback", True)["sequence"] == 10
        assert device.command("psql", *conn, "SELECT record FROM m10_fixture_data", env=env).stdout.strip() == b"written after upgrade"
        assert device.capture_identity() == identity
        assert (device.source / "pgdata/PG_VERSION").read_bytes() == before
        print("M10_REAL_LOCAL_GO_POSTGRES_INSTALL_UPGRADE_AND_RESTORE_OK", flush=True)
    finally:
        device.command("bash", device.ctl, "stop", ok=False, timeout=160)
        device.command("bash", device.gateway / "code/gateway-service.sh", "stop", ok=False, timeout=60)
        if (device.m9 / "service").exists():
            device.command("sv", "-w", "10", "exit", device.m9 / "service", ok=False, timeout=15)
        device.command("pg_ctl", "-D", device.source / "pgdata", "-m", "fast", "-w", "stop", ok=False, timeout=45)


if __name__ == "__main__":
    main()
