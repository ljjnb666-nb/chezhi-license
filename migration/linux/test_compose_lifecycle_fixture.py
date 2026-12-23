import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import compose_lifecycle_fixture as f
from compose_plan import Hold
import deployment_txn as txn


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)/"chezhi-l2-real.fixture"
        self.root.mkdir(mode=0o700)
        self.env = dict(GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
                        GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", RUNNER_TEMP=self.temp.name,
                        CHEZHI_PG_VOLUME="chezhi-l2-real-123-2-data",
                        CHEZHI_LICENSE_HOST="license.fixture.invalid", CHEZHI_ADMIN_HOST="admin.fixture.invalid",
                        CHEZHI_ORIGIN_INPUTS=str(self.root/"runtime"), CHEZHI_GATEWAY_INPUTS=str(self.root/"gateway"),
                        CHEZHI_ADMIN_INPUTS=str(self.root/"admin"), CHEZHI_ORIGIN_IMAGE="chezhi-l2-origin:ci",
                        CHEZHI_LICENSE_GATEWAY_IMAGE="chezhi-l2-license-gateway:ci",
                        CHEZHI_ADMIN_GATEWAY_IMAGE="chezhi-l2-admin-gateway:ci",
                        CHEZHI_PG_IMAGE="postgres@sha256:"+"a"*64)

    def test_exact_fixture_scope(self):
        self.assertEqual(f.fixture_scope(self.root,self.env), "chezhi-l2-real-123-2")

    def test_non_ci_and_foreign_targets_refused(self):
        for key, value in (("GITHUB_ACTIONS","false"),("RUNNER_ENVIRONMENT","self-hosted"),
                           ("GITHUB_RUN_ID","../1"),("CHEZHI_PG_VOLUME","production"),
                           ("CHEZHI_ADMIN_HOST","admin.example.org"),("CHEZHI_ORIGIN_INPUTS","/etc"),
                           ("CHEZHI_ORIGIN_IMAGE","other:latest"),("CHEZHI_PG_IMAGE","postgres:latest")):
            with self.subTest(key=key), self.assertRaises(Hold):
                f.fixture_scope(self.root,self.env|{key:value})

    def test_public_directory_denied(self):
        self.root.chmod(0o755)
        with self.assertRaises(Hold):
            f.fixture_scope(self.root,self.env)

    def test_symlink_directory_denied(self):
        link = Path(self.temp.name)/"chezhi-l2-real.link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(Hold):
            f.fixture_scope(link,self.env)

    def adapter(self):
        obj = object.__new__(f.Fixture)
        obj.inventory = Mock(return_value={"postgres":"running"})
        obj.compose = ["compose","-p","fixture"]
        obj.ids = {role:str(n)*64 for n,role in enumerate(f.SERVICES,1)}
        obj.run = Mock(return_value="")
        obj.all_stopped = Mock(return_value=False)
        obj.database_identity = Mock(return_value="foreign")
        obj.system_id = "expected"
        obj.origin_ready = Mock(return_value=False)
        return obj

    def test_unsafe_action_preconditions(self):
        for step in ("stop_database","start_origin","start_gateways","switch_runtime"):
            obj = self.adapter()
            with self.subTest(step=step), self.assertRaises(Hold):
                obj.apply(step, ())
            obj.run.assert_not_called()

    def test_gateway_stop_order(self):
        obj = self.adapter()
        obj.apply("stop_gateways", ())
        self.assertEqual([call.args[0] for call in obj.run.call_args_list],
                         [["stop","--time","25",obj.ids["admin-gateway"]],
                          ["stop","--time","25",obj.ids["license-gateway"]]])



    def test_install_lineage_checks_exact_container_ids_and_archive(self):
        fixture=Mock()
        fixture.deployment_id="a"*32
        fixture.manifest="b"*64
        fixture.trusted_db_digest="c"*64
        fixture.system_id="1234567890123456789"
        fixture.ids={role:str(n)*64 for n,role in enumerate(f.SERVICES,1)}
        binding=("d"*32,fixture.deployment_id,fixture.manifest)
        controller=self.root/"controller"
        controller.mkdir(mode=0o700)
        with txn.locked(str(controller)) as journal:
            journal.begin(*binding,"install_preprovisioned")
            with self.assertRaises(Hold):
                f.verify_install_lineage(fixture,journal)
            while journal.read()["phase"]!="committed":
                journal.advance(*binding,lambda *_:None,
                                lambda step,ctx:f.digest([ctx,step,fixture.ids,fixture.trusted_db_digest]))
            self.assertEqual(f.verify_install_lineage(fixture,journal),binding[0])
            stopped=("e"*32,*binding[1:])
            journal.begin_next(binding[0],*stopped,"stop")
            while journal.read()["phase"]!="committed":
                journal.advance(*stopped,lambda *_:None,
                                lambda step,ctx:f.digest([ctx,step,fixture.ids,fixture.system_id]))
            self.assertEqual(f.verify_install_lineage(fixture,journal),binding[0])
            fixture.ids["origin"]="9"*64
            with self.assertRaisesRegex(Hold,"fixture_lifecycle_receipt_changed"):
                f.verify_install_lineage(fixture,journal)
            fixture.ids["origin"]="2"*64
            self.assertEqual(f.verify_install_lineage(fixture,journal),binding[0])
            fixture.system_id="9876543210987654321"
            with self.assertRaisesRegex(Hold,"fixture_lifecycle_receipt_changed"):
                f.verify_install_lineage(fixture,journal)
            fixture.system_id="1234567890123456789"
        (controller/txn.archive_name(binding[0])).unlink()
        with txn.locked(str(controller)) as journal:
            with self.assertRaises(Hold):
                f.verify_install_lineage(fixture,journal)


    def test_database_baseline_requires_committed_original_receipt(self):
        directory=self.root/"db-init-controller"
        directory.mkdir(mode=0o700)
        project="fixture"
        binding=("a"*32,f.digest(project)[:32],"b"*64)
        baseline="c"*64
        path=self.root/"expected-db-identity"
        path.write_text(baseline)
        with txn.locked(str(directory)) as journal:
            journal.begin(*binding,"initialize_database")
        with self.assertRaises(Hold):
            f.verified_db_baseline(self.root,project)
        with txn.locked(str(directory)) as journal:
            while journal.read()["phase"]!="committed":
                journal.advance(*binding,lambda *_:None,
                                lambda step,ctx:f.digest([ctx,step,baseline]))
        self.assertEqual(f.verified_db_baseline(self.root,project),baseline)
        path.write_text("d"*64)
        with self.assertRaisesRegex(Hold,"fixture_db_initialization_receipt"):
            f.verified_db_baseline(self.root,project)


if __name__ == "__main__":
    unittest.main()
