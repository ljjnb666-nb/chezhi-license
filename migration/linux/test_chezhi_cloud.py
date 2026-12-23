import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

import chezhi_cloud as cli
from compose_plan import Hold


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.config=self.root/"config.json"
        self.data=dict(schema=cli.SCHEMA,state_dir=str(self.root/"state"),
                       bundle_root=str(self.root/"bundle"),manifest=str(self.root/"manifest"),
                       release=str(self.root/"release"),signature=str(self.root/"sig"),
                       public_key=str(self.root/"pub"),manifest_sha256="1"*64,
                       database_sha256="2"*64,public_key_sha256="3"*64,
                       source_commit="4"*40,minimum_sequence=1)
        self.write(self.data)

    def write(self,data):
        self.config.write_text(json.dumps(data))
        self.config.chmod(0o600)
        self.pin=cli.trust.sha(self.config.read_bytes())

    def run_cli(self,*command,pin=None):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            code=cli.main(["--config",str(self.config),"--config-sha256",pin or self.pin,*command])
        return code,json.loads(out.getvalue())

    def test_configuration_exact_private_and_pinned(self):
        self.assertEqual(cli.load_config(str(self.config),self.pin),self.data)
        with self.assertRaises(Hold):
            cli.load_config(str(self.config),"9"*64)
        for data in (dict(self.data,approved=True),dict(self.data,minimum_sequence=True),
                     dict(self.data,manifest="../manifest"),dict(self.data,signature=self.data["release"])):
            self.write(data)
            with self.assertRaises(Hold):
                cli.load_config(str(self.config),self.pin)
        self.write(self.data)
        self.config.chmod(0o644)
        with self.assertRaises(Hold):
            cli.load_config(str(self.config),self.pin)

    def test_mutating_cli_holds_without_docker_or_dispatch(self):
        with patch.object(cli,"report") as report,patch.object(cli,"dispatch_reviewed") as dispatch:
            for action in cli.OPERATIONS:
                code,result=self.run_cli(action)
                self.assertEqual(code,1)
                self.assertEqual(result["blocker"],"reviewed_host_integration_required")
                self.assertFalse(result["deployment_authorized"])
            report.assert_not_called()
            dispatch.assert_not_called()
        self.assertFalse((self.root/"state").exists())

    def test_status_does_not_contact_docker(self):
        (self.root/"state").mkdir(mode=0o700)
        with patch.object(cli.cloud_command,"local_command") as command,patch.object(cli,"verify_release") as release:
            code,result=self.run_cli("status")
            self.assertEqual(result["state"],"uninitialized")
            self.assertEqual(code,1)
            command.assert_not_called()
            release.assert_not_called()
        self.assertEqual(list((self.root/"state").iterdir()),[])

    def test_preflight_and_plan_never_authorize(self):
        data=dict(state="preflight_verified",mode="existing_adoption_candidate",
                  controller_state="recorded",database_identity_verified=True,remaining_gates=["fixture"])
        with patch.object(cli,"verify_release",return_value=({},{})),patch.object(cli.entry,"prepare",return_value=data):
            code,result=self.run_cli("preflight")
            self.assertEqual(code,0)
            self.assertFalse(result["production_ready"])
            for action in ("stop","upgrade","activate"):
                code,result=self.run_cli("plan",action)
                self.assertEqual(code,0)
                self.assertEqual(result["steps"],list(cli.txn.PLANS[cli.PLANS[action]]))
                self.assertFalse(result["deployment_authorized"])

    def test_fixed_library_dispatch(self):
        arguments={"state_dir":"/fixture","operator_raw":b"permit"}
        with patch.object(cli.cloud_command,"execute_operation") as lifecycle, \
             patch.object(cli.cloud_upgrade_command,"execute_upgrade") as upgrade, \
             patch.object(cli.cloud_activation_command,"activate") as activate:
            for action in ("install","start","stop"):
                cli.dispatch_reviewed(action,arguments,resume=True)
                lifecycle.assert_called_with(operation=cli.PLANS[action],resume=True,**arguments)
            cli.dispatch_reviewed("upgrade",arguments,resume=True)
            upgrade.assert_called_once_with(resume=True,**arguments)
            cli.dispatch_reviewed("activate",arguments)
            activate.assert_called_once_with(**arguments)
            for action,kwargs,resume in (("shell",{},False),("start",{"operation":"stop"},False),
                                          ("upgrade",{"resume":True},False),("activate",{},True)):
                with self.assertRaises(Hold):
                    cli.dispatch_reviewed(action,kwargs,resume=resume)


if __name__=="__main__":
    unittest.main()
