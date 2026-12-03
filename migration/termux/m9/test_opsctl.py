import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import opsctl


class ControlsTests(unittest.TestCase):
    def test_fixed_arguments_and_audit(self):
        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            work = root / ".chezhi-m9"
            work.mkdir(mode=0o700)
            run = Mock()
            run.return_value.returncode = 0
            self.assertEqual(opsctl.execute(root, Path("/termux"), "backup-now", run), 0)
            self.assertEqual(run.call_args.args[0], (Path("/termux/bin/bash"), root / ".chezhi-license-staging/managed-v1/code/supervisor.sh", "backup-now"))
            self.assertEqual(opsctl.execute(root, Path("/termux"), "backup-now; sh", run), 2)
            entries = [json.loads(line) for line in (work / "operations-audit.jsonl").read_text().splitlines()]
            self.assertEqual([entry["result"] for entry in entries], ["requested", "completed"])
            self.assertEqual(entries[0]["id"], entries[1]["id"])
            self.assertEqual(set(run.call_args.kwargs["env"]), {"HOME","PREFIX","PATH","TMPDIR","LANG","LC_ALL"})
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
