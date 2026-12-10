import copy
import unittest
from unittest.mock import patch

import runtime_adoption as a
from compose_plan import Hold

PROJECT="fixture"
VOLUME="fixture-data"
HOSTS={"license":"license.fixture.invalid","admin":"admin.fixture.invalid"}
PATHS={role:"/fixture/"+role for role in a.UIDS}
IDS={role:str(i+1)*64 for i,role in enumerate(a.ROLES)}
IMAGES={role:"sha256:"+str(i+5)*64 for i,role in enumerate(a.ROLES)}


class AdoptionTests(unittest.TestCase):
    def setUp(self):
        self.network={"Name":PROJECT+"_private","Driver":"bridge","Internal":True,
                      "Labels":{"com.docker.compose.project":PROJECT},"Containers":{IDS["postgres"]:{}}}
        self.containers={}
        for role in a.ROLES:
            pg=role=="postgres"
            config={"Labels":{"com.docker.compose.project":PROJECT,"com.docker.compose.service":role,
                              "com.docker.compose.oneoff":"False"},
                    "Env":[k+"="+v for k,v in a.expected_env(role,HOSTS).items()],
                    "User":a.UIDS.get(role,""),
                    "Entrypoint":a.PG_ENTRYPOINT if pg else a.APP_ENTRYPOINT[role],
                    "Cmd":a.PG_COMMAND if pg else
                       ["-edge-host",HOSTS["admin"],"-access-config","/admin/access.conf","-origin-ca","/admin/origin-ca",
                        "-cert","/admin/tls-cert","-key","/admin/tls-key"] if role=="admin-gateway" else []}
            if pg:
                config["Env"]+=["PGDATA=/var/lib/postgresql/18/docker","PGPORT=55439"]
            host={"NetworkMode":PROJECT+"_private" if pg else "container:"+IDS["postgres"],
                  "Memory":a.MEMORY[role]*a.MIB,"PidsLimit":128 if pg else 64,"RestartPolicy":{"Name":"no"},
                  "LogConfig":{"Type":"local","Config":{"max-size":"10m","max-file":"3"}},
                  "ReadonlyRootfs":not pg,"CapDrop":[] if pg else ["ALL"],
                  "SecurityOpt":[] if pg else ["no-new-privileges:true"]}
            mount={"Type":"volume","Name":VOLUME,"Destination":"/var/lib/postgresql","RW":True} if pg else {
                "Type":"bind","Source":PATHS[role],"Destination":a.TARGET[role],"RW":False}
            self.containers[role]={"Id":IDS[role],"Image":IMAGES[role],"Config":config,"HostConfig":host,
                                  "Mounts":[mount],"State":{"Status":"running"}}

    def check(self):
        return a.verify_inventory(PROJECT,VOLUME,PATHS,HOSTS,IMAGES,self.containers,self.network)

    def test_exact_running_and_stopped(self):
        self.assertEqual(self.check()["lifecycle"],"running")
        for c in self.containers.values():
            c["State"]["Status"]="exited"
        self.network["Containers"]={}
        self.assertEqual(self.check()["lifecycle"],"exited")

    def test_foreign_member_and_partial_stack(self):
        self.network["Containers"]["f"*64]={}
        with self.assertRaises(Hold):
            self.check()
        del self.network["Containers"]["f"*64]
        self.containers["origin"]["State"]["Status"]="exited"
        with self.assertRaises(Hold):
            self.check()
        result=a.verify_inventory(PROJECT,VOLUME,PATHS,HOSTS,IMAGES,self.containers,self.network,
                                  allow_partial=True)
        self.assertEqual(result["lifecycle"],"partial")
        self.assertEqual(result["states"]["origin"],"exited")
        self.containers["origin"]["HostConfig"]["Privileged"]=True
        with self.assertRaises(Hold):
            a.verify_inventory(PROJECT,VOLUME,PATHS,HOSTS,IMAGES,self.containers,self.network,allow_partial=True)

    def test_extra_environment_and_command_refused(self):
        origin=self.containers["origin"]["Config"]
        origin["Env"].append("CHEZHI_DATABASE_URL=unexpected")
        with self.assertRaises(Hold):
            self.check()
        origin["Env"].pop()
        self.containers["admin-gateway"]["Config"]["Cmd"][1]="other.invalid"
        with self.assertRaises(Hold):
            self.check()

    def test_privileged_mount_and_port_refused(self):
        origin=self.containers["origin"]
        for key,value in (("Privileged",True),("PortBindings",{"80/tcp":[{}]}),("CapAdd",["NET_ADMIN"]),("Memory",0)):
            with self.subTest(key=key):
                old=copy.deepcopy(origin["HostConfig"])
                origin["HostConfig"][key]=value
                with self.assertRaises(Hold):
                    self.check()
                origin["HostConfig"]=old
        origin["Mounts"][0]["RW"]=True
        with self.assertRaises(Hold):
            self.check()

    def test_collect_rejects_foreign_or_unavailable_volume_users(self):
        manifest={"project":PROJECT,"pg_volume":VOLUME,"hosts":HOSTS,
                  "images":{r.replace("-","_"):IMAGES[r] for r in a.ROLES},
                  "inputs":{r.replace("-","_"):PATHS[r] for r in a.UIDS}}
        def command(args):
            if args[:2]==["image","inspect"]:
                return args[-1]
            if args[:2]==["ps","-aq"] and args[-1].startswith("label="):
                return "\n".join(IDS.values())
            raise AssertionError(args)
        def inspect(_,args):
            if args[0]=="network":
                return self.network
            return next(c for c in self.containers.values() if c["Id"]==args[-1])
        with patch.object(a.plan,"volume_confirmed",return_value=True), \
             patch.object(a.plan,"image_confirmed",return_value=True), \
             patch.object(a.plan,"protected_inputs",return_value=True), \
             patch.object(a,"inspect",side_effect=inspect):
            for users in ({IDS["postgres"]},set(),{IDS["postgres"],"f"*64},None):
                with self.subTest(users=users), patch.object(a.plan,"volume_users",return_value=users):
                    if users=={IDS["postgres"]}:
                        self.assertEqual(a.collect(manifest,command)["state"],"structure_verified")
                    else:
                        with self.assertRaisesRegex(Hold,"adoption_volume_users_mismatch"):
                            a.collect(manifest,command)

    def test_wrong_image_or_volume_refused(self):
        pg=self.containers["postgres"]
        pg["Image"]="sha256:"+"f"*64
        with self.assertRaises(Hold):
            self.check()
        pg["Image"]=IMAGES["postgres"]
        pg["Mounts"][0]["Name"]="foreign"
        with self.assertRaises(Hold):
            self.check()


if __name__=="__main__":
    unittest.main()
