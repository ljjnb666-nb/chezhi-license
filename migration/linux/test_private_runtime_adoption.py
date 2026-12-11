import copy
import unittest
from unittest.mock import patch

import private_runtime_adoption as v
import private_deployment_contract as contract
import test_runtime_adoption as old
import test_private_deployment_contract as inputs
from compose_plan import Hold


class PrivateAdoptionTests(unittest.TestCase):
    def setUp(self):
        self.m = inputs.PrivateContractTests().manifest()
        f = old.AdoptionTests()
        f.setUp()
        self.c, self.n = copy.deepcopy(f.containers), copy.deepcopy(f.network)
        self.images = dict(old.IMAGES, **{"private-unix":"sha256:"+"f"*64})
        self.ids = dict(old.IDS, **{"private-unix":"e"*64})
        project = self.m["project"]
        self.n["Name"] = project+"_private"
        self.n["Labels"]["com.docker.compose.project"] = project
        for role, item in self.c.items():
            item["Config"]["Labels"]["com.docker.compose.project"] = project
            item["Config"]["Env"] = [k+"="+x for k,x in old.a.expected_env(role,self.m["hosts"]).items()]
            if role == "postgres":
                item["Config"]["Env"] += ["PGDATA=/var/lib/postgresql/18/docker","PGPORT=55439"]
                item["HostConfig"]["NetworkMode"] = project+"_private"
                item["Mounts"][0]["Name"] = self.m["pg_volume"]
            else:
                item["Mounts"][0]["Source"] = self.m["inputs"][role.replace("-", "_")]
        admin = self.c["admin-gateway"]["Config"]
        admin["Cmd"] = ["-edge-host",self.m["hosts"]["admin"],"-private-client-ca","/admin/client-ca",
                        "-private-client-pin","/admin/client-pin","-origin-ca","/admin/origin-ca",
                        "-cert","/admin/tls-cert","-key","/admin/tls-key"]
        self.c["private-unix"] = {
            "Id":self.ids["private-unix"],"Image":self.images["private-unix"],
            "Config":{"Labels":{"com.docker.compose.project":project,"com.docker.compose.service":"private-unix",
                                "com.docker.compose.oneoff":"False"},
                      "User":"65535:26091","Entrypoint":["/chezhi-private-unix"],"Cmd":["serve","26090"],"Env":[]},
            "HostConfig":{"NetworkMode":"container:"+self.ids["postgres"],"ReadonlyRootfs":True,"Privileged":False,
                          "CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],"Memory":32*old.a.MIB,
                          "PidsLimit":32,"RestartPolicy":{"Name":"no"},
                          "LogConfig":{"Type":"local","Config":{"max-size":"10m","max-file":"3"}}},
            "Mounts":[{"Type":"bind","Source":contract.SOCKET_DIR,"Destination":contract.SOCKET_DIR,
                       "RW":True,"Propagation":"rprivate"}],"State":{"Status":"running","Running":True}}
    
    def check(self):
        return v.verify_inventory(self.m,self.images,self.c,self.n)

    def test_running_and_stopped_exact_roles(self):
        self.assertEqual(self.check()["container_ids"],self.ids)
        for item in self.c.values():
            item["State"].update(Status="exited",Running=False)
        self.n["Containers"]={}
        self.assertEqual(self.check()["lifecycle"],"exited")

    def test_reject_wrong_admin_mode_and_old_verifier(self):
        with self.assertRaises(Hold):
            old.a.verify_inventory(self.m["project"],self.m["pg_volume"],
                {k:self.m["inputs"][k.replace("-","_")] for k in old.a.UIDS},
                self.m["hosts"],{k:self.images[k] for k in old.a.ROLES},
                {k:self.c[k] for k in old.a.ROLES},self.n)
        self.c["admin-gateway"]["Config"]["Cmd"] = ["-edge-host",self.m["hosts"]["admin"],
            "-access-config","/admin/access.conf","-origin-ca","/admin/origin-ca","-cert","/admin/tls-cert","-key","/admin/tls-key"]
        with self.assertRaises(Hold):
            self.check()

    def test_broker_boundary_matrix(self):
        base = copy.deepcopy(self.c)
        for change in (
            lambda c:c.pop("private-unix"),
            lambda c:c["private-unix"].update(Image="sha256:"+"0"*64),
            lambda c:c["private-unix"]["Config"].update(User="0:0"),
            lambda c:c["private-unix"]["Config"].update(Cmd=["serve","26092"]),
            lambda c:c["private-unix"]["Config"].update(Env=["LD_PRELOAD=foreign"]),
            lambda c:c["private-unix"]["HostConfig"].update(Privileged=True),
            lambda c:c["private-unix"]["HostConfig"].update(PortBindings={"80/tcp":[{}]}),
            lambda c:c["private-unix"]["HostConfig"].update(GroupAdd=["999"]),
            lambda c:c["private-unix"]["HostConfig"].update(Memory=0),
            lambda c:c["private-unix"]["Mounts"].append({"Source":"/var/run/docker.sock"}),
            lambda c:c["private-unix"]["Mounts"][0].update(Propagation="shared"),
            lambda c:c["private-unix"]["State"].update(Status="exited",Running=False),
        ):
            self.c=copy.deepcopy(base)
            change(self.c)
            with self.assertRaises(Hold):
                self.check()
        self.c=base

    def test_collect_twice_and_foreign_volume_user(self):
        import json
        release={"schema":contract.RELEASE,"images":{}}
        for role in contract.ROLES:
            key=role.replace("_","-")
            release["images"][role]={"reference":self.m["images"].get(role,role.replace("_","-")+"@sha256:"+"d"*64),
                "image_id":self.images.get(key,"sha256:"+"c"*64)}
        calls=[]
        def command(args):
            if args[:2]==["ps","-aq"] and args[-1].startswith("label="):
                calls.append(args)
                return "\n".join(self.ids.values())
            if args[:2]==["container","inspect"]:
                return json.dumps(next(x for x in self.c.values() if x["Id"]==args[-1]))
            if args[:2]==["network","inspect"]:
                return json.dumps(self.n)
            raise AssertionError(args)
        with patch.object(contract,"verify_local"),patch.object(v.p,"volume_confirmed",return_value=True):
            with patch.object(v.p,"volume_users",return_value={self.ids["postgres"]}):
                result=v.collect(self.m,release,command,input_check=lambda *a,**k:True)
                self.assertFalse(result["deployment_authorized"])
                self.assertEqual(len(calls),2)
            with patch.object(v.p,"volume_users",return_value={self.ids["postgres"],"d"*64}):
                with self.assertRaises(Hold):
                    v.collect(self.m,release,command,input_check=lambda *a,**k:True)
