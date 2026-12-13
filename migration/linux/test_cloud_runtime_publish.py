import copy
import json
import subprocess
import unittest
import cloud_runtime_publish as c

class CloudRuntimeObservationTests(unittest.TestCase):
    def setUp(self):
        self.pin=dict(deployment_id="d"*32,manifest_sha256="e"*64,
            ids={r:format(i,"064x") for i,r in enumerate(c.ROLES,1)},
            images={r:"sha256:"+format(i+10,"064x") for i,r in enumerate(c.ROLES,1)})
        self.rows={r:dict(id=self.pin["ids"][r],image=self.pin["images"][r],project="chezhi-cloud",role=r,
            oneoff="False",status="running",running=True,paused=False,restarting=False,oom=False,dead=False,
            exit=0,started="2026-01-01T00:00:00Z",finished="0001-01-01T00:00:00Z",health=None) for r in c.ROLES}
        self.rows["postgres"]["health"]="healthy"
    def command(self,args):
        if args==c.QUERY:
            return "\n".join(self.pin["ids"].values())
        self.assertEqual(args[:3],["container","inspect","--format"])
        self.assertEqual(args[3],c.FORMAT)
        return json.dumps(next(x for x in self.rows.values() if x["id"]==args[4]))
    def test_observed_and_failed(self):
        self.assertEqual(c.observe(self.pin,self.command)["postgres"],dict(state="running",health="healthy"))
        self.assertEqual(c.observe(self.pin,self.command)["origin"]["health"],"not_configured")
        self.rows["private-unix"].update(status="exited",running=False,exit=137)
        self.assertEqual(c.observe(self.pin,self.command)["private-unix"],dict(state="failed",health="not_running"))
    def test_identity_and_changed_hold(self):
        unknown={r:dict(state="unknown",health="unknown") for r in c.ROLES}
        self.rows["origin"]["image"]="sha256:"+"f"*64
        self.assertEqual(c.observe(self.pin,self.command),unknown)
        self.rows["origin"]["image"]=self.pin["images"]["origin"]
        def changed(args):
            result=self.command(args)
            if args==c.QUERY:
                self.rows["origin"]["started"]+="x"
            return result
        self.assertEqual(c.observe(self.pin,changed),unknown)
        self.assertEqual(c.observe(self.pin,lambda _:None),unknown)
        self.assertEqual(c.observe(self.pin,lambda _:""),unknown)
        def unavailable(args):
            raise subprocess.CalledProcessError(1,args)
        self.assertEqual(c.observe(self.pin,unavailable),unknown)

    def test_duplicate_on_inventory_reread_denied(self):
        queries=0
        def command(args):
            nonlocal queries
            result=self.command(args)
            if args==c.QUERY:
                queries+=1
                if queries==2:
                    return result+"\n"+self.pin["ids"]["origin"]
            return result
        self.assertEqual(c.observe(self.pin,command),{r:dict(state="unknown",health="unknown") for r in c.ROLES})
