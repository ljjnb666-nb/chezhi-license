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
            with self.assertRaises(Hold):
                j.read()
        self.assertEqual(t.status(self.directory)["state"], "ready")

    def test_receipt_write_failure_stays_pending(self):
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "start")
            effects = []
            real_save = t.save_state
            def save(directory, record):
                if record["phase"] == "pending":
                    return real_save(directory, record)
                raise OSError("fixture ENOSPC while saving receipt")
            with patch.object(t, "save_state", side_effect=save):
                with self.assertRaises(OSError):
                    j.advance(*BINDING, lambda step, _: effects.append(step), lambda *_: EVIDENCE)
            self.assertEqual(effects, ["verify_identity"])
            with self.assertRaises(Hold):
                j.read()
        with t.locked(self.directory) as j:
            self.assertEqual(j.read()["phase"], "pending")
            j.reconcile(*BINDING, lambda *_: EVIDENCE)
            self.assertEqual(j.read()["phase"], "ready")

    def test_post_rename_fsync_failure_invalidates_session(self):
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "start")
            real_fsync = os.fsync
            def fsync(fd):
                if fd == j.directory:
                    raise OSError("fixture directory fsync failure")
                return real_fsync(fd)
            with patch.object(t.os, "fsync", side_effect=fsync):
                with self.assertRaises(OSError):
                    j.advance(*BINDING, lambda *_: self.fail("intent durability unknown"), lambda *_: EVIDENCE)
            with self.assertRaises(Hold):
                j.read()
        with t.locked(self.directory) as j:
            self.assertEqual(j.read()["phase"], "pending")
            with self.assertRaises(Hold):
                j.reconcile(*BINDING, lambda *_: None)

    def test_upgrade_freezes_writers_before_backup_and_switch(self):
        steps = t.PLANS["upgrade"]
        self.assertLess(steps.index("verify_candidate"), steps.index("quiesce_ingress"))
        self.assertLess(steps.index("stop_origin"), steps.index("verify_writers_quiesced"))
        self.assertLess(steps.index("verify_writers_quiesced"), steps.index("verify_paired_backup"))
        self.assertLess(steps.index("verify_paired_backup"), steps.index("stop_database"))
        self.assertLess(steps.index("verify_stopped"), steps.index("switch_runtime"))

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

    def test_preprovisioned_install_intent_order_and_no_replay(self):
        effects = []
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "install_preprovisioned")
            j.advance(*BINDING, lambda step,_: effects.append(step), lambda *_: EVIDENCE)
            def interrupted(step,_):
                effects.append(step)
                raise RuntimeError("lost database acknowledgement")
            with self.assertRaises(RuntimeError):
                j.advance(*BINDING, interrupted, lambda *_: EVIDENCE)
        with t.locked(self.directory) as j:
            with self.assertRaises(Hold):
                j.advance(*BINDING, lambda *_: self.fail("replayed install"), lambda *_: EVIDENCE)
            j.reconcile(*BINDING, lambda *_: EVIDENCE)
            while j.read()["phase"] != "committed":
                j.advance(*BINDING, lambda step,_: effects.append(step), lambda *_: EVIDENCE)
            self.assertEqual(effects,list(t.PLANS["install_preprovisioned"]))
            with self.assertRaises(Hold):
                j.begin_next(BINDING[0],"e"*32,*BINDING[1:],"start")
            stopped=("e"*32,*BINDING[1:])
            j.begin_next(BINDING[0],*stopped,"stop")
            self.finish(j,stopped,"stop")
            started=("f"*32,*BINDING[1:])
            j.begin_next(stopped[0],*started,"start")
            self.finish(j,started,"start")
            self.assertEqual(t.archive_record(j.directory,BINDING[0])["operation"],"install_preprovisioned")
            with self.assertRaises(Hold):
                j.begin_next(started[0],*BINDING,"stop")

    def test_database_init_pending_registration_never_replays(self):
        effects=[]
        with t.locked(self.directory) as j:
            j.begin(*BINDING,"initialize_database")
            for _ in range(6):
                j.advance(*BINDING,lambda step,_:effects.append(step),lambda *_:EVIDENCE)
            def lost_ack(step,_):
                effects.append(step)
                raise RuntimeError("lost acknowledgement")
            with self.assertRaises(RuntimeError):
                j.advance(*BINDING,lost_ack,lambda *_:EVIDENCE)
        with t.locked(self.directory) as j:
            self.assertEqual(j.read()["phase"],"pending")
            with self.assertRaises(Hold):
                j.advance(*BINDING,lambda *_:self.fail("replayed"),lambda *_:EVIDENCE)
            j.reconcile(*BINDING,lambda *_:EVIDENCE)
            while j.read()["phase"]!="committed":
                j.advance(*BINDING,lambda step,_:effects.append(step),lambda *_:EVIDENCE)
            self.assertEqual(effects,list(t.PLANS["initialize_database"]))
            with self.assertRaises(Hold):
                j.begin_next(BINDING[0],"e"*32,*BINDING[1:],"start")

    def test_plans_refuse_restore_or_downgrade(self):
        with t.locked(self.directory) as j:
            for op in ("restore", "rollback", "install", "arbitrary"):
                with self.assertRaises(Hold):
                    j.begin(*BINDING, op)
            self.assertIsNone(j.read())



    def finish(self, journal, binding, operation):
        journal.begin(*binding, operation)
        while journal.read()["phase"] != "committed":
            journal.advance(*binding, lambda *_: None, lambda *_: EVIDENCE)

    def test_rotate_single_controller_and_reject_history_replay(self):
        other = ("e"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            self.finish(j, BINDING, "stop")
            old = j.read()
            j.begin_next(BINDING[0], *other, "start")
            self.assertEqual(t.archive_record(j.directory, BINDING[0]), old)
            self.assertEqual(j.begin_next(BINDING[0], *other, "start"), j.read())
            self.assertEqual(j.read()["previous_transaction_id"], BINDING[0])
            self.finish(j, other, "start")
            with self.assertRaisesRegex(Hold, "journal_history_replay"):
                j.begin_next(other[0], *BINDING, "stop")
            self.assertEqual(j.read()["transaction_id"], other[0])

    def test_rotation_rejects_pending_foreign_and_same_direction(self):
        other = ("e"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            j.begin(*BINDING, "stop")
            with self.assertRaises(Hold):
                j.begin_next(BINDING[0], *other, "start")
            self.finish(j, BINDING, "stop")
            for previous, binding, op in ((BINDING[0], other, "stop"),
                                           ("f"*32, other, "start"),
                                           (BINDING[0], (other[0],"f"*32,other[2]), "start"),
                                           (BINDING[0], (other[0],other[1],"f"*64), "start"),
                                           (BINDING[0], other, "upgrade")):
                with self.subTest(previous=previous,op=op), self.assertRaises(Hold):
                    j.begin_next(previous, *binding, op)
            self.assertEqual(j.read()["transaction_id"], BINDING[0])

    def test_rotation_archive_then_failed_current_write_can_resume(self):
        other = ("e"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            self.finish(j, BINDING, "stop")
            old = j.read()
            real_save = t.save_state
            def save(directory, record, destination=t.STATE):
                if destination == t.STATE:
                    raise OSError("fixture interrupted before new current record")
                return real_save(directory, record, destination)
            with patch.object(t, "save_state", side_effect=save), self.assertRaises(OSError):
                j.begin_next(BINDING[0], *other, "start")
            with self.assertRaises(Hold):
                j.read()
        with t.locked(self.directory) as j:
            self.assertEqual(j.read(), old)
            self.assertEqual(t.archive_record(j.directory, BINDING[0]), old)
            j.begin_next(BINDING[0], *other, "start")
            self.assertEqual(j.read()["transaction_id"], other[0])

    def test_archive_conflict_and_missing_current_hold(self):
        other = ("e"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            self.finish(j, BINDING, "stop")
            old = j.read()
            conflicting = dict(old, receipts=[dict(r,evidence_sha256="f"*64) for r in old["receipts"]])
            t.save_state(j.directory, conflicting, t.archive_name(BINDING[0]))
            with self.assertRaisesRegex(Hold, "journal_archive_conflict"):
                j.begin_next(BINDING[0], *other, "start")
            self.assertEqual(j.read(), old)
        (Path(self.directory)/t.STATE).unlink()
        with t.locked(self.directory) as j:
            with self.assertRaisesRegex(Hold, "journal_missing_with_history"):
                j.begin(*other, "start")

    def test_archive_symlink_is_not_overwritten(self):
        other = ("e"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            self.finish(j, BINDING, "stop")
            target = Path(self.directory)/"foreign"
            target.write_text("untouched")
            (Path(self.directory)/t.archive_name(BINDING[0])).symlink_to(target)
            with self.assertRaises(OSError):
                j.begin_next(BINDING[0], *other, "start")
            self.assertEqual(target.read_text(), "untouched")



    def test_rotation_binds_exact_predecessor_and_missing_archive_blocks_effects(self):
        second = ("e"*32, *BINDING[1:])
        third = ("f"*32, *BINDING[1:])
        fourth = ("1"*32, *BINDING[1:])
        with t.locked(self.directory) as j:
            self.finish(j, BINDING, "stop")
            j.begin_next(BINDING[0], *second, "start")
            self.finish(j, second, "start")
            j.begin_next(second[0], *third, "stop")
            self.finish(j, third, "stop")
            j.begin_next(third[0], *fourth, "start")
            # Same deployment, same opposite operation, but not the real predecessor.
            with self.assertRaisesRegex(Hold, "journal_predecessor_mismatch"):
                j.begin_next(BINDING[0], *fourth, "start")
            self.assertEqual(j.read()["previous_transaction_id"], third[0])
        (Path(self.directory)/t.archive_name(third[0])).unlink()
        with t.locked(self.directory) as j:
            with self.assertRaisesRegex(Hold, "journal_predecessor_missing_or_invalid"):
                j.advance(*fourth, lambda *_: self.fail("history missing"), lambda *_: EVIDENCE)


if __name__ == "__main__":
    unittest.main()
