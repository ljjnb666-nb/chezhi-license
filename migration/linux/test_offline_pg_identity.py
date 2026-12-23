import unittest
from unittest.mock import Mock
from compose_plan import Hold
from offline_pg_identity import parse_control,observe_clean_cluster

SYSTEM="1234567890123456789"
RAW="pg_control version number: 1800\nDatabase system identifier: "+SYSTEM+"\nDatabase cluster state: shut down"
VOLUME="chezhi-l2-real-123-2-data"
IMAGE="sha256:"+"a"*64
STOPPED=dict.fromkeys(("postgres","origin","license-gateway","admin-gateway"),"exited")


class OfflinePGTests(unittest.TestCase):
    def test_parse_clean(self):
        self.assertEqual(parse_control(RAW),SYSTEM)

    def test_reject_unclean_ambiguous_and_invalid(self):
        for raw in (None,"",RAW.replace("shut down","in production"),
                    RAW.replace("shut down","shut down in recovery"),
                    RAW+"\nDatabase system identifier: "+SYSTEM,
                    RAW.replace(SYSTEM,"99999999999999999999"),
                    RAW.replace(SYSTEM,"0")):
            with self.subTest(raw=raw),self.assertRaises(Hold):
                parse_control(raw)

    def test_observer_is_networkless_readonly_and_pinned(self):
        inventory=Mock(return_value=STOPPED)
        command=Mock(return_value=RAW)
        self.assertEqual(observe_clean_cluster(VOLUME,IMAGE,inventory,command),SYSTEM)
        args=command.call_args.args[0]
        self.assertEqual(args[:6],["run","--rm","--pull","never","--network","none"])
        self.assertIn("--read-only",args)
        self.assertIn("type=volume,src="+VOLUME+",dst=/var/lib/postgresql,readonly,volume-nocopy",args)
        self.assertEqual(args[args.index("--entrypoint")+1:args.index("--entrypoint")+3],["/bin/sh",IMAGE])
        self.assertEqual(inventory.call_count,2)

    def test_foreign_volume_image_or_live_writer_denied_before_probe(self):
        for volume,image,states in (("production",IMAGE,STOPPED),(VOLUME,"postgres:latest",STOPPED),
                                    (VOLUME,IMAGE,dict(STOPPED,postgres="running")),
                                    (VOLUME,IMAGE,dict(STOPPED,origin="running"))):
            command=Mock()
            with self.assertRaises(Hold):
                observe_clean_cluster(volume,image,Mock(return_value=states),command)
            command.assert_not_called()

    def test_inventory_changes_and_failed_probe_hold(self):
        for states,raw in (([STOPPED,dict(STOPPED,postgres="running")],RAW),
                           ([STOPPED,STOPPED],None)):
            with self.assertRaises(Hold):
                observe_clean_cluster(VOLUME,IMAGE,Mock(side_effect=states),Mock(return_value=raw))


if __name__=="__main__":
    unittest.main()
