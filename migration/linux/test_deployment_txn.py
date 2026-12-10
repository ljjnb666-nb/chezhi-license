import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

from compose_plan import Hold
import deployment_txn as t

BINDING = ("a"*32, "b"*32, "c"*64)
EVIDENCE = "d"*64


def child_crash(directory):
    with t.locked(directory) as journal:
        journal.begin(*BINDING, "start")
        def apply(step, binding):
            # A real durable side-effect followed by an abrupt process death.
            path = Path(directory)/"fixture-effect"
            with path.open("wb") as stream:
                stream.write(step.encode())
                stream.flush()
                os.fsync(stream.fileno())
            os.kill(os.getpid(), signal.SIGKILL)
        journal.advance(*BINDING, apply, lambda *_: EVIDENCE)


def child_contend(directory, pipe):
    try:
        with t.locked(directory):
            pipe.send("unexpected_lock")
    except Hold as exc:
        pipe.send(str(exc))
    finally:
        pipe.close()


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = self.tmp.name

    def test_order_and_idempotent_completion(self):
        effects = []
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "upgrade")
            while j.read()["phase"] != "committed":
                j.advance(*BINDING, lambda step, binding: effects.append((step,binding)),
                          lambda step, binding: EVIDENCE)
            self.assertEqual([x[0] for x in effects], list(t.PLANS["upgrade"]))
            self.assertTrue(all(x[1] == BINDING for x in effects))
            self.assertEqual(j.begin(*BINDING, "upgrade")["phase"], "committed")
            j.advance(*BINDING, lambda *_: self.fail("committed replay"), lambda *_: self.fail("committed observe"))
            with self.assertRaises(Hold):
                j.begin("e"*32, *BINDING[1:], "start")
        report = t.status(self.directory)
        self.assertEqual(report["state"], "committed")
        self.assertEqual(report["completed_steps"], len(t.PLANS["upgrade"]))
        self.assertFalse(report["production_ready"])
        self.assertNotIn(BINDING[0], json.dumps(report))

    def test_real_cross_process_lock(self):
        ctx = multiprocessing.get_context("spawn")
        with t.locked(self.directory):
            reader, writer = ctx.Pipe(duplex=False)
            process = ctx.Process(target=child_contend, args=(self.directory, writer))
            process.start()
            writer.close()
            try:
                self.assertTrue(reader.poll(10))
                self.assertEqual(reader.recv(), "journal_busy")
            finally:
                reader.close()
                process.join(10)
                if process.is_alive():
                    process.kill()
                    process.join()
            self.assertEqual(process.exitcode, 0)
        with t.locked(self.directory):
            pass

    def test_real_sigkill_recovery_never_replays(self):
        ctx = multiprocessing.get_context("spawn")
        process = ctx.Process(target=child_crash, args=(self.directory,))
        process.start()
        process.join(10)
        if process.is_alive():
            process.kill()
            process.join()
            self.fail("crash fixture timeout")
        self.assertEqual(process.exitcode, -signal.SIGKILL)
        self.assertEqual(t.status(self.directory)["state"], "pending")
        with t.locked(self.directory) as j:
            with self.assertRaises(Hold):
                j.advance(*BINDING, lambda *_: self.fail("replayed"), lambda *_: EVIDENCE)
            with self.assertRaises(Hold):
                j.reconcile(*BINDING, lambda *_: None)
            self.assertEqual(j.read()["phase"], "pending")
            def observe(step, binding):
                data = (Path(self.directory)/"fixture-effect").read_bytes()
                return hashlib.sha256(data).hexdigest() if data == step.encode() and binding == BINDING else None
            result = j.reconcile(*BINDING, observe)
            self.assertEqual(result["phase"], "ready")
            self.assertEqual(result["receipts"][0]["step"], "verify_identity")

    def test_intent_write_failure_prevents_apply(self):
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "stop")
            with patch.object(t, "save_state", side_effect=OSError("fixture ENOSPC")):
                with self.assertRaises(OSError):
                    j.advance(*BINDING, lambda *_: self.fail("unsafe apply"), lambda *_: EVIDENCE)
            self.assertEqual(j.read()["phase"], "ready")

    def test_receipt_write_failure_stays_pending(self):
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "start")
            def apply(*_):
                pass
            def observe(*_):
                # Fail when saving the evidence, after durable intent and apply.
                with patch.object(t, "save_state", side_effect=OSError("fixture failure")):
                    self.assertRaises(OSError, j.acknowledge, j.read(), EVIDENCE)
                return None
            with self.assertRaises(Hold):
                j.advance(*BINDING, apply, observe)
            self.assertEqual(j.read()["phase"], "pending")

    def test_binding_and_invalid_evidence(self):
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "start")
            with self.assertRaises(Hold):
                j.advance(BINDING[0], BINDING[1], "f"*64, lambda *_: self.fail("wrong binding"), lambda *_: EVIDENCE)
            with self.assertRaises(Hold):
                j.advance(*BINDING, lambda *_: None, lambda *_: "untrusted")
            self.assertEqual(j.read()["phase"], "pending")

    def test_invalid_state_refuses_no_overwrite(self):
        path = Path(self.directory)/t.STATE
        raw = b'{"schema":"wrong","schema":"duplicate"}'
        path.write_bytes(raw)
        path.chmod(0o600)
        with t.locked(self.directory) as j:
            with self.assertRaises(Hold):
                j.begin(*BINDING, "start")
        self.assertEqual(path.read_bytes(), raw)

    def test_permissions_and_symlinks(self):
        root = Path(self.directory)
        root.chmod(0o755)
        try:
            with self.assertRaises(Hold):
                with t.locked(self.directory):
                    self.fail("public state directory")
        finally:
            root.chmod(0o700)
        target = root/"target"
        target.write_text("untouched")
        (root/t.LOCK).symlink_to(target)
        with self.assertRaises(OSError):
            with t.locked(self.directory):
                self.fail("symlink lock")
        self.assertEqual(target.read_text(), "untouched")

    def test_status_does_not_write_and_expired_lock_rejected(self):
        self.assertEqual(t.status(self.directory)["state"], "empty")
        self.assertEqual(list(Path(self.directory).iterdir()), [])
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "start")
        with self.assertRaises(Hold):
            j.read()

    def test_plans_refuse_restore_or_downgrade(self):
        with t.locked(self.directory) as j:
            for op in ("restore", "rollback", "install", "arbitrary"):
                with self.assertRaises(Hold):
                    j.begin(*BINDING, op)
            self.assertIsNone(j.read())


if __name__ == "__main__":
    unittest.main()
