import copy
import json
import os
from pathlib import Path
import subprocess
import unittest

import cloud_monitoring_contract as c
import private_deployment_contract as v
from compose_plan import Hold
from test_private_deployment_contract import PrivateContractTests

class CloudMonitoringOverlayTests(unittest.TestCase):
    def test_real_compose_render(self):
        if os.environ.get("CHEZHI_REQUIRE_PRIVATE_COMPOSE")!="1":
            self.skipTest("hosted Compose gate")
        here=Path(__file__).resolve().parent
        m=PrivateContractTests().manifest()
        node,dep,md="b"*32,m["deployment_id"],"e"*64
        env={"PATH":"/usr/local/bin:/usr/bin:/bin",**v.compose_environment(m),**c.expected_env(node,dep,md)}
        command=["docker","compose","--env-file","/dev/null","-f",str(here/"compose.runtime-candidate.yml"),
                 "-f",str(here/"compose.private-admin-candidate.yml"),"--profile","runtime","--profile","admin"]
        def render(extra):
            raw=subprocess.run(command+extra+["config","--format","json"],env=env,check=True,
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
            return json.loads(raw.stdout)
        base=render([])
        overlay=here/"compose.cloud-monitoring-candidate.yml"
        self.assertEqual(overlay.read_text().count("create_host_path: false"),3)
        candidate=render(["-f",str(overlay)])
        self.assertTrue(c.verify_overlay(base,candidate,node,dep,md))
        for alter in (
            lambda x:x["services"]["origin"]["volumes"][-1].update(read_only=False),
            lambda x:x["services"]["origin"]["volumes"][-1].update(source="/run/docker.sock"),
            lambda x:x["services"]["origin"]["volumes"][-1]["bind"].update(create_host_path=True),
            lambda x:x["services"]["origin"]["environment"].update(CHEZHI_CLOUD_OPS_NODE_ID="c"*32),
            lambda x:x["services"]["admin-gateway"].update(privileged=True),
        ):
            changed=copy.deepcopy(candidate)
            alter(changed)
            with self.assertRaises(Hold):
                c.verify_overlay(base,changed,node,dep,md)
        print("U2_REAL_COMPOSE_MONITORING_OVERLAY_EXACT_READONLY_DIFF PASS")
