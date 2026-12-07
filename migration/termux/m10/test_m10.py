from contextlib import ExitStack
import datetime as dt
import errno
import http.client
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cloud import Cloud, HOSTS, SERVICES
from deploy import fetch
from device import Device, dump_contents
from engine import Engine
from monitor import normalize
from protocol import BINARIES, Hold, atomic, lease, sha, verified_release


class Fixture:
    def __init__(self, fs):
        self.fs = fs
        self.failure = None
        self.next = 10

    def assert_environment(self):
        if self.failure == "space":
            raise Hold("insufficient_space")

    def make_version(self, sequence):
        return {"sequence": sequence, "commit": f"{sequence:040x}", "ceiling": sequence,
                "postgres": 18, "files": {"chezhi-server": str(sequence), BINARIES[2]: "unchanged"}}

    def adopt(self, previous):
        return previous or self.make_version(9)

    def intake(self, target):
        if self.failure == "download":
            raise Hold("release_download_incomplete")
        return target

    def verify(self, source, target):
        return self.make_version(self.next), target

    def assert_new(self):
        if (self.fs / "db").exists():
            raise Hold("not_a_new_device")

    def initialize(self, staged, version):
        (self.fs / "db").write_text("customer records")
        if self.failure == "install_crash":
            os.kill(os.getpid(), signal.SIGKILL)
        (self.fs / "initialized").touch()

    def configure_new(self, staged, version):
        if not (self.fs / "initialized").exists():
            raise Hold("partial_install_requires_operator")

    def start_new(self):
        pass

    def accept_new(self, version):
        pass

    def validate_current(self, version):
        if self.failure == "postgres":
            raise Hold("postgres_major_incompatible")

    def validate_payload(self, staged, version):
        pass

    def preupgrade(self):
        if self.failure == "network":
            raise Hold("public_network_not_stable")

    def check_candidate_schema(self, staged, version):
        if self.failure == "schema":
            raise Hold("candidate_schema_incompatible_requires_maintenance")

    def check_before_stop(self, target):
        self.preupgrade()

    def backup_and_restore(self, target):
        if self.failure == "network_during_backup":
            self.failure = "network"
        return {"tables": 16}

    def save_previous(self, target, old):
        (target / "previous").mkdir()

    def swap_lock(self):
        return lease(self.fs / "swap.lock", create=True)

    def stop_for_swap(self, target):
        (self.fs / "stopped").touch()

    def replace(self, target, staged, new, old, recovering):
        (self.fs / "program").write_text(str(new["sequence"]))
        if self.failure == "swap_crash" and not recovering:
            os.kill(os.getpid(), signal.SIGKILL)

    def start_after_swap(self, target):
        (self.fs / "stopped").unlink(missing_ok=True)

    def accept_after_swap(self, target, version, recovering=False):
        if self.failure == "accept" and not recovering:
            raise Hold("post_switch_readiness_failed")

    def restore_boot(self, target):
        pass


class BootGuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.device = Device(home, home)
        self.device.boot.mkdir(mode=0o700, parents=True)
        self.device.admin.mkdir(mode=0o700)
        self.target = home / "transaction"
        self.saved = self.target / "previous"
        self.saved.mkdir(mode=0o700, parents=True)
        self.hooks = self.device.boot_paths()
        self.lock = self.device.admin / "operation.lock"
        expected = {hook.name: sha(hook.name.encode()) for hook in self.hooks}
        for hook in self.hooks:
            atomic(self.saved / hook.name, hook.name.encode(), 0o700)
        atomic(self.saved / "layout.json", json.dumps({"boot": expected}).encode())
        with lease(self.lock, create=True):
            pass

    def test_m9_operations_and_deployment_are_mutually_exclusive(self):
        self.device.m9.mkdir(mode=0o700)
        operations = self.device.m9 / "operations.lock"
        with lease(operations, create=True):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.fail("entered a switch while an M9 operation was active")
        with lease(self.lock):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.fail("entered a switch while the admin lock was held")
            with lease(operations):
                pass
        with self.device.swap_lock():
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with lease(operations):
                    self.fail("an M9 operation entered an active switch")

    def test_connector_locks_are_both_held_and_released_on_contention(self):
        self.device.license_tunnel.mkdir(mode=0o700, parents=True)
        license_lock = self.device.license_tunnel / "operation.lock"
        with lease(license_lock, create=True):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.fail("entered a switch while the license lock was held")
        with lease(self.lock):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.fail("entered a switch while the admin lock was held")
            with lease(license_lock):
                pass
        with self.device.swap_lock():
            for path in (license_lock, self.lock):
                with self.assertRaisesRegex(Hold, "maintenance_busy"):
                    with lease(path):
                        self.fail("connector lock was released before the switch finished")

    def test_conflicting_boot_entry_or_admin_lock_preserves_all_hooks(self):
        for hook in self.hooks:
            atomic(hook, hook.name.encode())
        with lease(self.lock):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.device.stop_for_swap(self.target)
            self.assertEqual([hook.read_text() for hook in self.hooks], [hook.name for hook in self.hooks])
        atomic(self.hooks[1], b"changed-by-operator")
        with self.assertRaisesRegex(Hold, "unexpected_boot_entry"):
            self.device.stop_for_swap(self.target)
        self.assertEqual([hook.read_text() for hook in self.hooks], [self.hooks[0].name, "changed-by-operator"])

    def test_boot_restore_validates_entire_set_before_writing(self):
        first, second = self.hooks
        with lease(self.lock):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                with self.device.swap_lock():
                    self.device.restore_boot(self.target)
            self.assertFalse(any(hook.exists() for hook in self.hooks))
        atomic(second, b"changed-by-operator")
        with self.assertRaisesRegex(Hold, "unexpected_boot_entry"):
            self.device.restore_boot(self.target)
        self.assertFalse(first.exists())
        self.assertEqual(second.read_bytes(), b"changed-by-operator")
        second.unlink()
        atomic(self.saved / second.name, b"damaged")
        with self.assertRaisesRegex(Hold, "boot_backup_mismatch"):
            self.device.restore_boot(self.target)
        self.assertFalse(any(hook.exists() for hook in self.hooks))
        atomic(self.saved / second.name, second.name.encode(), 0o700)
        self.device.restore_boot(self.target)
        self.device.restore_boot(self.target)
        self.assertEqual([hook.read_text() for hook in self.hooks], [hook.name for hook in self.hooks])


class BackupPublicationTests(unittest.TestCase):
    def test_v12_and_unknown_schema_block_before_backup(self):
        from types import SimpleNamespace
        for value in (b"hold\n", b"", b"unexpected\n"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                device = Device(root, root)
                with patch.object(device, "compatible_database"), patch.object(device, "command", return_value=SimpleNamespace(stdout=value)) as command:
                    with self.assertRaisesRegex(Hold, "v12_requires_coordinated_maintenance"):
                        device.backup_and_restore(root)
                    self.assertEqual(command.call_count, 1)
                    self.assertEqual(command.call_args.args[0], "psql")
                    self.assertFalse((root / "backup").exists())

    def test_v12_archive_toc_blocks_publication(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            device = Device(root, root)
            def command(name, *args, **kwargs):
                if name == "psql":
                    return SimpleNamespace(stdout=b"legacy\n")
                if name == "pg_dump":
                    self.assertIn("--exclude-table-data=chezhi_card_recovery.sealed", args)
                    atomic(args[args.index("-f") + 1], b"fixture")
                    return SimpleNamespace(stdout=b"")
                if name == "pg_restore":
                    return SimpleNamespace(stdout=b"42; 1259 123 TABLE chezhi_card_recovery sealed owner\n")
                self.fail("unexpected command")
            with patch.object(device, "compatible_database"), patch.object(device, "command", side_effect=command):
                with self.assertRaisesRegex(Hold, "v12_requires_coordinated_maintenance"):
                    device.backup_and_restore(root)
            self.assertFalse((root / "backup").exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_failed_restore_encryption_or_checksum_does_not_publish_archive(self):
        for fail in ("restore", "encrypt", "checksum", None):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                device = Device(root, root)
                atomic(root / "backup-recipient", ("age1" + "a" * 58).encode())

                def command(name, *args, **kwargs):
                    from types import SimpleNamespace
                    if name == "psql":
                        return SimpleNamespace(stdout=b"legacy\n")
                    if name == "pg_restore":
                        return SimpleNamespace(stdout=b"42; 1259 123 TABLE public chezhi_cards owner\n")
                    if name == "pg_dump":
                        atomic(args[args.index("-f") + 1], b"fixture backup")
                    elif name == "age":
                        atomic(args[args.index("-o") + 1], b"fixture ciphertext")
                        if fail == "encrypt":
                            raise Hold("fixture_encryption_failed")
                    else:
                        self.fail(f"unexpected command {name}")

                def restore(path):
                    self.assertEqual(path.read_bytes(), b"fixture backup")
                    if fail == "restore":
                        raise Hold("fixture_restore_failed")
                    return 16

                def write_metadata(path, data, *args):
                    if fail == "checksum" and path.name == "ciphertext.sha256":
                        raise OSError(errno.ENOSPC, "fixture failed to write checksum")
                    atomic(path, data, *args)

                with patch("device.atomic", side_effect=write_metadata), patch.object(device, "compatible_database"), patch.object(device, "command", side_effect=command), \
                     patch.object(device, "restore_dump", side_effect=restore):
                    if fail:
                        error = OSError if fail == "checksum" else Hold
                        with self.assertRaises(error):
                            device.backup_and_restore(root)
                        self.assertFalse((root / "backup").exists())
                        self.assertEqual(list(root.iterdir()), [root / "backup-recipient"])
                    else:
                        result = device.backup_and_restore(root)
                        self.assertTrue(result["encrypted_copy_staged"])
                        self.assertEqual((root / "backup/database.sha256").read_text().strip(), sha(b"fixture backup"))
                        self.assertEqual((root / "backup/ciphertext.sha256").read_text().strip(), sha(b"fixture ciphertext"))


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.device = Fixture(self.path)
        self.events = []
        self.engine = Engine(self.path / "state", self.device, self.events.append)

    def run_op(self, name):
        return self.engine.run(name, confirmed=True)

    def crash(self, op):
        child = os.fork()
        if not child:
            self.run_op(op)
            os._exit(20)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), -signal.SIGKILL)

    def test_fresh_install_and_repeat_denial(self):
        self.assertEqual(self.run_op("install")["sequence"], 10)
        self.assertEqual([e["state"] for e in self.events], ["detecting", "downloading", "verifying", "installing", "configuring", "starting", "accepting", "complete"])
        with self.assertRaisesRegex(Hold, "already_registered"):
            self.run_op("install")
        self.assertEqual((self.path / "db").read_text(), "customer records")

    def test_adopt_and_upgrade_rollback_preserve_database(self):
        db = self.path / "db"
        db.write_text("existing")
        self.run_op("adopt")
        self.assertEqual(self.run_op("adopt")["sequence"], 9)
        self.assertEqual(self.run_op("upgrade")["sequence"], 10)
        self.assertEqual(self.run_op("upgrade")["sequence"], 10)
        db.write_text("new post-upgrade business")
        self.assertEqual(self.run_op("rollback")["sequence"], 9)
        self.assertEqual(db.read_text(), "new post-upgrade business")
        with self.assertRaisesRegex(Hold, "equivocation"):
            self.run_op("upgrade")

    def test_no_stop_if_download_network_disk_database_bad(self):
        self.run_op("adopt")
        for failure in ("download", "network", "space", "postgres", "schema"):
            with self.subTest(failure=failure):
                self.device.failure = failure
                with self.assertRaises(Hold):
                    self.run_op("upgrade")
                self.assertFalse((self.path / "stopped").exists())
                self.assertEqual(self.engine.load()["state"], "failed")
        self.device.failure = None
        self.assertEqual(self.run_op("upgrade")["sequence"], 10)

    def test_network_loss_during_backup_leaves_service_running(self):
        self.run_op("adopt")
        self.device.failure = "network_during_backup"
        with self.assertRaisesRegex(Hold, "public_network_not_stable"):
            self.run_op("upgrade")
        tx = self.engine.load()
        self.assertEqual(tx["state"], "failed")
        self.assertNotIn("swap_intent", tx)
        self.assertFalse((self.path / "stopped").exists())
        self.assertEqual(self.engine.installed()["sequence"], 9)
        self.assertIn("backup", [event["state"] for event in tx["history"]])

    def test_interrupted_completion_does_not_roll_back_committed_switch(self):
        self.run_op("adopt")
        write_event = self.engine.event
        def fail_completion(tx, state, *args, **fields):
            if state == "complete":
                raise OSError(errno.ENOSPC, "fixture journal write failure")
            return write_event(tx, state, *args, **fields)

        with patch.object(self.engine, "event", side_effect=fail_completion):
            with self.assertRaises(OSError):
                self.run_op("upgrade")
        self.assertEqual(self.engine.load()["state"], "accepting")
        self.assertEqual(self.engine.installed()["sequence"], 10)
        resumed = Engine(self.path / "state", self.device, self.events.append)
        with patch.object(self.device, "stop_for_swap") as stop:
            self.assertEqual(resumed.run("resume", confirmed=True)["sequence"], 10)
            stop.assert_not_called()
        self.assertEqual(resumed.load()["state"], "complete")
        self.assertEqual((self.path / "program").read_text(), "10")

    def test_interrupted_verified_rollback_finalizes_without_another_stop(self):
        self.run_op("adopt")
        self.device.failure = "accept"
        write_event = self.engine.event

        def fail_terminal_event(tx, state, *args, **fields):
            if state == "rolled_back":
                raise OSError(errno.ENOSPC, "fixture terminal write failure")
            return write_event(tx, state, *args, **fields)

        with patch.object(self.engine, "event", side_effect=fail_terminal_event):
            with self.assertRaises(OSError):
                self.run_op("upgrade")
        self.assertEqual(self.engine.load()["state"], "rollback_verified")
        self.assertEqual((self.path / "program").read_text(), "9")
        resumed = Engine(self.path / "state", self.device, self.events.append)
        with patch.object(self.device, "stop_for_swap") as stop:
            self.assertEqual(resumed.run("resume", confirmed=True)["disposition"], "rolled_back")
            stop.assert_not_called()
        self.assertEqual(resumed.load()["state"], "rolled_back")
        self.assertEqual(resumed.installed()["sequence"], 9)

    def test_swap_holds_one_management_lock_through_automatic_rollback(self):
        self.run_op("adopt")
        active_lock = self.path / "swap.lock"
        phases = ("stop_for_swap", "replace", "start_after_swap", "accept_after_swap", "restore_boot")
        count = []

        def verify_locked(method):
            def check(*args, **kwargs):
                with self.assertRaisesRegex(Hold, "maintenance_busy"):
                    with lease(active_lock):
                        pass
                count.append(method.__name__)
                return method(*args, **kwargs)
            return check

        with ExitStack() as stack:
            swap = stack.enter_context(patch.object(self.device, "swap_lock", wraps=self.device.swap_lock))
            for phase in phases:
                stack.enter_context(patch.object(self.device, phase, side_effect=verify_locked(getattr(self.device, phase))))
            self.run_op("upgrade")
            swap.assert_called_once_with()
            swap.reset_mock()
            self.device.next = 11
            self.device.failure = "accept"
            self.assertEqual(self.run_op("upgrade")["disposition"], "rolled_back")
            swap.assert_called_once_with()
        self.assertEqual(count, list(phases) + list(phases[:-1]) + list(phases))

    def test_swap_intent_write_failure_never_stops_old_service(self):
        self.run_op("adopt")
        save = atomic

        def fail_intent(path, data, *args, **kwargs):
            if path == self.engine.path:
                state = json.loads(data)
                if state["state"] == "installing" and state.get("swap_intent"):
                    raise OSError(errno.ENOSPC, "fixture write failure before swap")
            return save(path, data, *args, **kwargs)

        with patch("engine.atomic", side_effect=fail_intent), patch.object(self.device, "stop_for_swap") as stop:
            with self.assertRaises(OSError):
                self.run_op("upgrade")
            stop.assert_not_called()
        self.assertEqual(self.engine.load()["state"], "backup")
        self.assertEqual(self.engine.installed()["sequence"], 9)
        self.assertEqual(self.run_op("resume")["disposition"], "retry_with_new_transaction")

    def test_rejected_health_rolls_back(self):
        self.run_op("adopt")
        self.device.failure = "accept"
        self.assertEqual(self.run_op("upgrade")["disposition"], "rolled_back")
        self.assertEqual((self.path / "program").read_text(), "9")
        self.assertFalse((self.path / "stopped").exists())

    def test_install_sigkill_never_reinitializes(self):
        self.device.failure = "install_crash"
        self.crash("install")
        with self.assertRaisesRegex(Hold, "partial_install"):
            self.run_op("resume")
        self.assertEqual(self.engine.load()["state"], "manual")
        self.assertEqual((self.path / "db").read_text(), "customer records")
        (self.path / "initialized").touch()
        self.assertEqual(self.run_op("resume")["sequence"], 10)

    def test_sigkill_during_binary_switch_recovers_known_baseline(self):
        self.run_op("adopt")
        self.device.failure = "swap_crash"
        self.crash("upgrade")
        self.assertEqual((self.path / "program").read_text(), "10")
        with self.assertRaisesRegex(Hold, "requires_resume"):
            self.run_op("upgrade")
        self.device.failure = None
        self.assertEqual(self.run_op("resume")["disposition"], "rolled_back")
        self.assertEqual((self.path / "program").read_text(), "9")

    def test_concurrent_deploy_lock_and_confirmation(self):
        with lease(self.engine.root / "deploy.lock", create=True):
            with self.assertRaisesRegex(Hold, "maintenance_busy"):
                self.run_op("adopt")
        with self.assertRaisesRegex(Hold, "authorization"):
            self.engine.run("adopt")
        self.assertIsNone(self.engine.load())


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.executable = shutil.which("openssl")
        self.key = self.directory / "key"
        subprocess.run([self.executable, "genpkey", "-algorithm", "ED25519", "-out", self.key], check=True)
        self.pub = subprocess.check_output([self.executable, "pkey", "-in", self.key, "-pubout"])

    def bundle(self, architecture=183):
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:18] = b"\x03\0"
        header[18:20] = architecture.to_bytes(2, "little")
        header[20] = 1
        content = {name: bytes(header) for name in BINARIES} | {"source-commit.txt": b"a" * 40 + b"\n"}
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as z:
            for name, data in content.items():
                z.writestr(name, data)
        archive = output.getvalue()
        manifest = json.dumps({"schema": "chezhi.release.v1", "channel": "stable", "sequence": 10,
                               "commit": "a" * 40, "target": "android-arm64", "postgres": 18,
                               "archive_sha256": sha(archive), "files": {n: sha(d) for n, d in content.items()}}).encode()
        manifest_path = self.directory / "manifest"
        manifest_path.write_bytes(manifest)
        signature = subprocess.check_output([self.executable, "pkeyutl", "-sign", "-inkey", self.key, "-rawin", "-in", manifest_path])
        return manifest, signature, archive

    def verify(self, parts):
        return verified_release(self.pub, *parts, self.executable, os.environ.copy())

    def test_accept_valid_signatures_and_reject_forgery(self):
        manifest, signature, archive = self.bundle()
        self.assertEqual(self.verify((manifest, signature, archive))[0]["sequence"], 10)
        with self.assertRaisesRegex(Hold, "invalid_release_signature"):
            self.verify((manifest, b"\0" * 64, archive))
        with self.assertRaisesRegex(Hold, "invalid_release_manifest"):
            self.verify((manifest, signature, archive[:-1]))

    def test_signed_x64_still_rejected(self):
        with self.assertRaisesRegex(Hold, "wrong_release_architecture"):
            self.verify(self.bundle(62))

    def test_interrupted_http_transfer_does_not_publish_partial_release(self):
        class BrokenResponse(io.BytesIO):
            headers = {"Content-Length": "24"}

            def read(self, *args):
                raise http.client.IncompleteRead(b"first bytes", 13)

        inbox = self.directory / "inbox"
        inbox.mkdir(mode=0o700)
        atomic(inbox / "manifest.json", b"previous validated manifest")
        with patch("deploy.urllib.request.build_opener") as opener:
            opener.return_value.open.return_value = BrokenResponse()
            with self.assertRaisesRegex(Hold, "release_download_incomplete"):
                fetch(self.directory, 10, {})
        self.assertEqual((inbox / "manifest.json").read_bytes(), b"previous validated manifest")
        self.assertEqual(len(list(inbox.iterdir())), 1)


class MonitorTests(unittest.TestCase):
    def test_coverage_and_admin_edge_semantics(self):
        now = dt.datetime(2026, 12, 1, 0, 0, tzinfo=dt.timezone.utc)
        row = {"latest": "up", "up": 1, "down": 0, "unknown": 0, "expected": 1}
        value = {"schema": "chezhi.external.v2", "sampled_at": "2026-12-01T00:00:00Z", "window_start": "2026-12-01T00:00:00Z",
                 "checks": {"license_contract": row, "admin_access_edge": row,
                            "admin_backend": dict(row, latest="unknown", up=0, unknown=1)}}
        self.assertEqual(normalize(value, now), value)
        value["checks"]["admin_backend"] = row
        with self.assertRaisesRegex(Hold, "unproven"):
            normalize(value, now)

    def test_copy_archive_row_order_and_sequence_state(self):
        table = b"COPY public.example (x) FROM stdin;\nb\na\n\\.\n"
        seq = b"SELECT pg_catalog.setval('public.example_seq', 27, true);\n"
        original = dump_contents(table + seq)
        self.assertEqual(original, ({b"example": [b"a", b"b"]}, {b"'public.example_seq'": (27, True)}))
        self.assertNotEqual(original, dump_contents(table + seq.replace(b"27", b"26")))
        self.assertNotEqual(original, dump_contents(table + seq.replace(b"true", b"false")))
        self.assertNotEqual(original, dump_contents(table))
        with self.assertRaisesRegex(Hold, "invalid_archive_sequence"):
            dump_contents(table + seq + seq)

    def test_restore_comparison_includes_projection_rows(self):
        raw = b"COPY public.chezhi_cards (position) FROM stdin;\n1\n\\.\n"
        projection = b"COPY chezhi_perf_projection.status (shard, kind, expiry, n) FROM stdin;\n0\t1\t0\t1\n\\.\n"
        original, _ = dump_contents(raw + projection)
        self.assertEqual(set(original), {b"chezhi_cards", b"chezhi_perf_projection.status"})
        self.assertNotEqual(dump_contents(raw + projection), dump_contents(raw))
        self.assertNotEqual(dump_contents(raw + projection), dump_contents(raw + projection.replace(b"\t1\n", b"\t2\n")))

    def test_restore_comparison_includes_offline_ledger(self):
        raw = b"COPY public.chezhi_cards (position) FROM stdin;\n1\n\\.\n"
        ledger = b"COPY chezhi_offline_activation.issuance (nonce, revision) FROM stdin;\nfixture\t2\n\\.\n"
        original, _ = dump_contents(raw + ledger)
        self.assertEqual(set(original), {b"chezhi_cards", b"chezhi_offline_activation.issuance"})
        self.assertNotEqual(dump_contents(raw + ledger), dump_contents(raw))
        self.assertNotEqual(dump_contents(raw + ledger), dump_contents(raw + ledger.replace(b"\t2\n", b"\t3\n")))
        with self.assertRaisesRegex(Hold, "unrecognized_copy_archive_table"):
            dump_contents(ledger.replace(b"chezhi_offline_activation", b"unknown_schema"))


class FilesystemTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("M10_ENOSPC_FIXTURE"), "requires dedicated 1 MiB tmpfs")
    def test_real_enospc_preserves_published_file(self):
        target = Path("/m10-low/pointer")
        atomic(target, b"known old bytes")
        with self.assertRaises(OSError) as missing:
            atomic(target, bytes(2 * 1024 * 1024))
        self.assertEqual(missing.exception.errno, errno.ENOSPC)
        self.assertEqual(target.read_bytes(), b"known old bytes")
        self.assertEqual(list(target.parent.iterdir()), [target])


class CloudTests(unittest.TestCase):
    class Fixture(Cloud):
        def __init__(self):
            self.cfg = dict(account="fixture", zone="fixture", license_tunnel="lid", admin_tunnel="aid", access_app="app",
                            access_email="synthetic@example.invalid", access_team="fixture-team")
            self.existing = {host: [] for host in HOSTS.values()}
            self.posts = 0
            self.wrong_audience = False

        def request(self, path, payload=None):
            if payload is not None:
                self.posts += 1
                self.existing[payload["name"]].append(payload)
                return payload
            if path.endswith("/access/apps/app/policies"):
                return [{"decision": "allow", "include": [{"email": {"email": self.cfg["access_email"]}}]}]
            if path.endswith("/access/apps/app"):
                return {"domain": HOSTS["admin"], "type": "self_hosted", "aud": "a" * 64}
            if path.endswith("/schedules"):
                return {"schedules": [{"cron": "*/5 * * * *"}]}
            if path.endswith("/subdomain"):
                return {"enabled": False, "previews_enabled": False}
            if path.endswith("configurations"):
                key = "admin" if "/aid/" in path else "license"
                host = HOSTS["admin"] if key == "admin" else "license.example.invalid"
                origin = {"httpHostHeader": host, "originServerName": host, "caPool": "protected-ca.pem"}
                if key == "admin":
                    origin["access"] = {"required": True, "teamName": "fixture-team",
                                        "audTag": [("b" if self.wrong_audience else "a") * 64]}
                return {"config": {"ingress": [{"hostname": HOSTS[key], "service": SERVICES[key], "originRequest": origin},
                                               {"service": "http_status:404"}]}}
            if "/cfd_tunnel/" in path:
                return {"config_src": "cloudflare", "status": "healthy"}
            if "dns_records?name=" in path:
                return self.existing[path.split("=")[-1]]
            return {"name": "082515.online"}

    def test_no_duplicate_creation_and_conflict_denial(self):
        fixture = self.Fixture()
        fixture.apply_dns()
        fixture.apply_dns()
        self.assertEqual(fixture.posts, 2)
        fixture.existing[HOSTS["admin"]].append({"name": HOSTS["admin"], "type": "A"})
        with self.assertRaisesRegex(Hold, "cloud_manual_review"):
            fixture.apply_dns()
        self.assertEqual(fixture.posts, 2)

    def test_wrong_access_audience_blocks_dns(self):
        fixture = self.Fixture()
        fixture.wrong_audience = True
        with self.assertRaisesRegex(Hold, "cloud_manual_review"):
            fixture.apply_dns()
        self.assertEqual(fixture.posts, 0)


if __name__ == "__main__":
    unittest.main()
