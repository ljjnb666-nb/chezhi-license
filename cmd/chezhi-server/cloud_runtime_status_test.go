package main

import (
    "encoding/json"
    "strings"
    "testing"
    "time"
)

func TestCloudRuntimeContract(t *testing.T){
    node,dep,manifest:=strings.Repeat("b",32),strings.Repeat("d",32),strings.Repeat("e",64)
    roles:=map[string]map[string]string{}
    for _,r:=range []string{"postgres","origin","license-gateway","admin-gateway","private-unix"}{roles[r]=map[string]string{"state":"running","health":"not_configured"}}
    roles["postgres"]["health"]="healthy"
    roles["private-unix"]=map[string]string{"state":"failed","health":"not_running"}
    raw,_:=json.Marshal(map[string]any{"schema":"chezhi.cloud.runtime-status.v1","node_id":node,"deployment_id":dep,"manifest_sha256":manifest,"sampled_at_unix":1800000000,"roles":roles})
    now:=time.Unix(1800000000,0)
    v:=parseCloudRuntime(raw,node,dep,manifest,now)
    if v==nil||!v.Fresh||len(v.Rows)!=5||v.Rows[0].Health!="Docker 健康检查通过"||v.Rows[1].Health!="未配置健康检查"||v.Rows[4].State!="异常退出"{t.Fatal(v)}
    stale:=parseCloudRuntime(raw,node,dep,manifest,now.Add(181*time.Second))
    if stale==nil||stale.Fresh||len(stale.Rows)!=0{t.Fatal("stale")}
    for _,bad:=range []string{strings.Replace(string(raw),`"failed"`,`"running"`,1),strings.Replace(string(raw),`"healthy"`,`"good"`,1),strings.Replace(string(raw),`"state":"running"`,`"state":"running","state":"exited"`,1),strings.Replace(string(raw),`"health":"healthy"`,`"health":"healthy","log":"secret"`,1)}{
        if parseCloudRuntime([]byte(bad),node,dep,manifest,now)!=nil{t.Fatal("bad runtime accepted")}
    }
    if parseCloudRuntime(raw,node,dep,strings.Repeat("f",64),now)!=nil{t.Fatal("wrong binding")}
}
