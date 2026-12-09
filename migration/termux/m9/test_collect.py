"""Local test data only; the monitor is never pointed at production."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import json

import collect


class CollectorTests(unittest.TestCase):
    def test_only_typed_events_leave_log_reader(self):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path)
            stamp = collect.utc()
            (folder / "current").write_text(
                f"{stamp} ERR network is unreachable cookie=SENSITIVE_CANARY\n"
                f"{stamp} INF Registered tunnel connection ip=SENSITIVE_IP\n"
                f"{stamp} ERR unrelated SENSITIVE_PASSWORD\n"
            )
            events, history = collect.summarize_logs(folder, "license")
            self.assertEqual([event["kind"] for event in events], ["network", "recovered"])
            self.assertEqual(history, stamp)
            self.assertNotIn("SENSITIVE", json.dumps(events))

    def test_private_input_and_external_coverage(self):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path)
            target = folder / "external.json"
            now = collect.utc()
            record = {"schema": "chezhi.external.v2", "sampled_at": now, "window_start": now,
                      "checks": {
                          "license_contract": {"latest": "up", "up": 2, "down": 1, "unknown": 1, "expected": 6,
                                               "secret": "SENSITIVE"},
                          "admin_backend": {"latest": ["not an enum"], "up": 1, "down": 0, "unknown": 0, "expected": 1},
                      }}
            target.write_text(json.dumps(record))
            target.chmod(0o600)
            values = collect.external(folder)
            self.assertEqual(values["license_contract"]["expected"], 6)
            self.assertNotIn("admin_backend", values)
            self.assertNotIn("SENSITIVE", json.dumps(values))
            record["sampled_at"] = "2020-01-01T00:00:00Z"
            target.write_text(json.dumps(record))
            self.assertEqual(collect.external(folder), {})

    def test_paired_backup_mode_and_redaction(self):
        with tempfile.TemporaryDirectory() as path:
            folder=Path(path)
            root=folder/".chezhi-license-staging"
            root.mkdir()
            self.assertEqual(collect.paired_backup_info(folder,folder),("ordinary",{}))
            marker=root/"card-recovery-enabled"
            marker.write_text("invalid")
            marker.chmod(0o600)
            self.assertEqual(collect.paired_backup_info(folder,folder),("hold",{}))
            marker.write_text("production\n")
            self.assertEqual(collect.paired_backup_info(folder,folder),("paired",{}))
            sample=folder/"paired-status.json"
            sample.write_text(json.dumps({"schema":"chezhi.pair.ops.v1","sampled_at":"2026-12-09T12:00:00Z",
                 "state":"verified","count":1,"secret":"PRIVATE_CANARY","receipt_state":"unconfigured"}))
            sample.chmod(0o600)
            mode,observed=collect.paired_backup_info(folder,folder)
            self.assertEqual(mode,"paired")
            self.assertEqual(observed["count"],1)
            self.assertEqual(observed["sampled_at"],"2026-12-09T12:00:00Z")
            self.assertNotIn("secret",observed)
            marker.unlink()
            (root/"managed-pairs").mkdir()
            self.assertEqual(collect.paired_backup_info(folder,folder),("hold",{}))

    def test_backup_digest_is_not_restore_evidence(self):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path)
            backup = folder / ".chezhi-license-staging/managed-daily/2026-11-30"
            backup.mkdir(parents=True)
            archive = backup / "database.dump"
            archive.write_bytes(b"archive marker")
            (backup / "SHA256SUMS").write_text("f" * 64 + "  database.dump\n")
            with mock.patch("collect.run") as process:
                status = collect.backup_info(folder, folder, [])
                self.assertEqual(status["checksum"], "fail")
                self.assertNotIn("decode", status)
                self.assertNotIn("restore", status)
                process.assert_not_called()

    def test_publish_private_and_atomically_replace(self):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path)
            collect.publish(folder, {"first": 1})
            collect.publish(folder, {"second": 2})
            self.assertEqual(collect.read_json(folder / "snapshot.json"), {"second": 2})
            self.assertEqual([file.name for file in folder.iterdir()], ["snapshot.json"])


if __name__ == "__main__":
    unittest.main()