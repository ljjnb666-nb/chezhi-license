import multiprocessing
import os
import unittest
from unittest.mock import patch

from compose_plan import Hold
import deployment_txn as txn
import migration_consumption as consumption
import test_migration_handoff_evidence as fixture

NOW = fixture.NOW
AUTHORITY = "b"*32


def worker(path, source, expected, pair, start, result):
    start.wait(10)
    try:
        report = consumption.consume(path, AUTHORITY, source, *pair[0], *pair[1],
                                     expected, clock=lambda: NOW)
        result.put(("consumed", report["transaction_id"]))
    except Hold as exc:
        result.put(("hold", str(exc)))


def crash_after_commit(path, source, expected, pair):
    consumption.consume(path, AUTHORITY, source, *pair[0], *pair[1],
                        expected, clock=lambda: NOW)
    os._exit(0)


class MigrationConsumptionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.MigrationHandoffEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root / "authority"
        self.root.mkdir(mode=0o700)
        self.path = str(self.root)
        self.expected = self.fixture.expected
        self.source = {k: self.expected[k] for k in consumption.SOURCE}
        self.lock = self.root / consumption.LOCK
        self.state = self.root / consumption.STATE
        self.lock.touch(mode=0o600)
        # Provisioning is intentionally test-only, never an automatic
        # initialization path in the experimental consumption module.
        with txn.open_directory(self.path) as directory:
            txn.save_private_json(directory, dict(schema=consumption.SCHEMA,
                                  authority_id=AUTHORITY, source=self.source,
                                  consumption=None), consumption.STATE)

    def use(self, pair=None, expected=None, **kwargs):
        a, b = pair or self.fixture.pair()
        return consumption.consume(self.path, AUTHORITY, self.source, *a, *b,
                                   self.expected if expected is None else expected,
                                   **({"clock": lambda: NOW} | kwargs))

    def observe(self):
        return consumption.observe(self.path, AUTHORITY, self.source)

    def test_single_use_and_new_transaction_replay(self):
        self.assertFalse(self.observe()["permit_consumed"])
        pair = self.fixture.pair()
        report = self.use(pair)
        self.assertTrue(report["permit_consumed"])
        self.assertEqual(report, self.observe())
        for k in ("source_fenced", "target_writer_granted", "activation_authorized", "production_ready"):
            self.assertIs(report[k], False)
        with self.assertRaisesRegex(Hold, "consumption_already_used"):
            self.use(pair)
        self.expected["transaction_id"] = "c"*32
        with self.assertRaisesRegex(Hold, "consumption_already_used"):
            self.use()
        self.assertEqual(self.observe(), report)

    def test_bad_signature_and_expiry_leave_ledger_unchanged(self):
        initial = self.state.read_bytes()
        a, b = self.fixture.pair()
        with self.assertRaises(Hold):
            self.use((a, (b[0], bytes(64), *b[2:])))
        for end in (NOW+60, NOW-1):
            ticks = iter((NOW, end))
            with self.assertRaisesRegex(Hold, "consumption_expired_or_clock_rollback"):
                self.use((a, b), clock=lambda: next(ticks))
        self.assertEqual(self.state.read_bytes(), initial)

    def test_missing_or_invalid_state_never_recreated(self):
        pair = self.fixture.pair()
        self.state.unlink()
        with self.assertRaisesRegex(Hold, "consumption_missing_ledger"):
            self.use(pair)
        self.assertFalse(self.state.exists())
        self.state.write_bytes(b'{}')
        self.state.chmod(0o600)
        with self.assertRaises(Hold):
            self.use(pair)
        self.assertEqual(self.state.read_bytes(), b'{}')
        self.lock.unlink()
        with self.assertRaisesRegex(Hold, "consumption_not_provisioned"):
            self.use(pair)
        self.assertFalse(self.lock.exists())

    def test_private_file_and_authority_binding(self):
        with self.assertRaises(Hold):
            consumption.observe(self.path, "d"*32, self.source)
        with self.assertRaises(Hold):
            consumption.observe(self.path, AUTHORITY,
                                dict(self.source, source_generation=18))
        self.state.chmod(0o644)
        with self.assertRaises(Hold):
            self.observe()
        self.state.chmod(0o600)
        self.lock.chmod(0o644)
        with self.assertRaises(Hold):
            self.observe()

    def test_competing_processes_only_one_consumes(self):
        ctx = multiprocessing.get_context("fork")
        start, result = ctx.Event(), ctx.Queue()
        args = []
        for tid in ("a"*32, "c"*32):
            self.expected["transaction_id"] = tid
            args.append((dict(self.expected), self.fixture.pair()))
        children = [ctx.Process(target=worker, args=(self.path, self.source, expected, pair, start, result))
                    for expected, pair in args]
        try:
            for child in children:
                child.start()
            start.set()
            outcomes = [result.get(timeout=15) for _ in children]
            for child in children:
                child.join(10)
                self.assertEqual(child.exitcode, 0)
            winners = [tid for state, tid in outcomes if state == "consumed"]
            self.assertEqual(len(winners), 1)
            self.assertEqual(self.observe()["transaction_id"], winners[0])
        finally:
            for child in children:
                if child.is_alive():
                    child.terminate()
                child.join(5)
            result.close()

    def test_abrupt_exit_after_durable_commit(self):
        ctx = multiprocessing.get_context("fork")
        pair = self.fixture.pair()
        child = ctx.Process(target=crash_after_commit,
                            args=(self.path, self.source, self.expected, pair))
        child.start()
        try:
            child.join(15)
            self.assertEqual(child.exitcode, 0)
            self.assertTrue(self.observe()["permit_consumed"])
            with self.assertRaisesRegex(Hold, "consumption_already_used"):
                self.use(pair)
        finally:
            if child.is_alive():
                child.terminate()
            child.join(5)

    def test_storage_failure_before_or_after_commit_is_not_success(self):
        pair = self.fixture.pair()
        real = txn.save_private_json
        with patch.object(txn, "save_private_json", side_effect=OSError("fixture before write")):
            with self.assertRaises(OSError):
                self.use(pair)
        self.assertFalse(self.observe()["permit_consumed"])
        def uncertain(*args):
            real(*args)
            raise OSError("fixture after commit, before response")
        with patch.object(txn, "save_private_json", side_effect=uncertain):
            with self.assertRaises(OSError):
                self.use(pair)
        self.assertTrue(self.observe()["permit_consumed"])
        with self.assertRaisesRegex(Hold, "consumption_already_used"):
            self.use(pair)


if __name__ == "__main__":
    unittest.main()
