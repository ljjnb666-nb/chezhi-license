import unittest
from pathlib import Path
from unittest.mock import Mock
import upgrade_switch as s
from compose_plan import Hold

IDS={role:str(i+1)*64 for i,role in enumerate(s.adoption.ROLES)}
IMAGES={role:"sha256:"+str(i+5)*64 for i,role in enumerate(s.adoption.ROLES)}


class SwitchTests(unittest.TestCase):
    def test_fixed_commands(self):
        for roles in (("origin",),("license-gateway","admin-gateway"),s.APP_ROLES):
            args=s.switch_args(roles)
            self.assertEqual(args[-len(roles):],list(roles))
            for flag in ("--no-start","--no-deps","--no-build","--force-recreate"):
                self.assertIn(flag,args)
            self.assertEqual(args[args.index("--pull")+1],"never")
            self.assertNotIn("postgres",args)
        for roles in ((),("postgres",),("origin","origin"),("admin-gateway","origin"),("--remove-orphans",)):
            with self.assertRaises(Hold):
                s.switch_args(roles)
        self.assertIn("chezhi-cloud",s.switch_command(Path("/tmp"),("origin",)))

    def test_exact_new_stopped_and_unchanged_ids(self):
        ids=dict(IDS,origin="a"*64)
        result=dict(container_ids=ids,image_ids=IMAGES,states=dict.fromkeys(IDS,"exited"))
        result["states"]["origin"]="created"
        self.assertEqual(s.verify_replacement(IDS,result,("origin",),IMAGES),ids)
        for role,state in (("origin","running"),("origin","exited"),("postgres","running")):
            with self.assertRaises(Hold):
                s.verify_replacement(IDS,dict(result,states=dict(result["states"],**{role:state})),
                                     ("origin",),IMAGES)
        for changed in (dict(ids,postgres="b"*64),dict(ids,origin=IDS["origin"]),
                        dict(ids,origin=IDS["postgres"])):
            with self.assertRaises(Hold):
                s.verify_replacement(IDS,dict(result,container_ids=changed),("origin",),IMAGES)
        with self.assertRaises(Hold):
            s.verify_replacement(IDS,dict(result,image_ids=dict(IMAGES,origin="sha256:"+"f"*64)),
                                 ("origin",),IMAGES)


if __name__=="__main__":
    unittest.main()
