import copy
import unittest

import private_upgrade as u
import private_deployment_contract as v
from compose_plan import Hold
from test_private_deployment_contract import PrivateContractTests

class PrivateUpgradeTests(unittest.TestCase):
    def test_transition_matrix(self):
        old=PrivateContractTests().manifest()
        new=copy.deepcopy(old)
        images={r:{"reference":old["images"].get(r,"fixture-"+r.replace("_","-")+"@sha256:"+str(i)*64),
                   "image_id":"sha256:"+str(i)*64} for i,r in enumerate(v.ROLES,1)}
        a=dict(schema=v.RELEASE,source_commit="a"*40,sequence=1,platform="linux/amd64",
               images=images,files=dict.fromkeys(v.FILES,"a"*64))
        b=copy.deepcopy(a)
        b.update(source_commit="b"*40,sequence=2)
        b["images"]["origin"]={"reference":"new-origin@sha256:"+"f"*64,"image_id":"sha256:"+"f"*64}
        new["images"]["origin"]=b["images"]["origin"]["reference"]
        self.assertEqual(u.transition(old,new,a,b),("origin",))
        for change in (
            lambda m,r:m["private_admin"].update(peer_uid=26092),
            lambda m,r:r["files"].update({v.HELPER:"b"*64}),
            lambda m,r:r["images"]["paired_backup"].update(image_id="sha256:"+"e"*64),
            lambda m,r:r.update(sequence=1),
            lambda m,r:r["images"]["origin"].update(image_id=a["images"]["origin"]["image_id"]),
            lambda m,r:(m["images"].update(private_unix="new-broker@sha256:"+"e"*64),
                         r["images"].update(private_unix={"reference":m["images"]["private_unix"],"image_id":"sha256:"+"e"*64})),
        ):
            m,r=copy.deepcopy(new),copy.deepcopy(b)
            change(m,r)
            with self.assertRaises(Hold):
                u.transition(old,m,a,r)
        with self.assertRaises(Hold):
            u.switch_args(("postgres",))
        with self.assertRaises(Hold):
            u.switch_args(("private-unix",))
