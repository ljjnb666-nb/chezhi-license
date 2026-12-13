package main

import (
    "fmt"
    "strings"
    "testing"
    "time"
)

func TestCloudControllerContract(t *testing.T){
    node,dep,manifest:=strings.Repeat("b",32),strings.Repeat("d",32),strings.Repeat("e",64)
    raw:=fmt.Sprintf(`{"schema":"chezhi.cloud.controller-status.v1","node_id":"%s","deployment_id":"%s","manifest_sha256":"%s","sampled_at_unix":1800000000,"state":"recorded","lifecycle":"install_recorded","daily_backup":"recorded_today"}`,node,dep,manifest)
    now:=time.Unix(1800000000,0)
    v:=parseCloudController([]byte(raw),node,dep,manifest,now)
    if v==nil||!v.Fresh||v.Backup!="今日备份已记录"{t.Fatal(v)}
    stale:=parseCloudController([]byte(raw),node,dep,manifest,now.Add(181*time.Second))
    if stale==nil||stale.Fresh||stale.Backup!=""{t.Fatal("stale status")}
    for _,bad:=range []string{strings.Replace(raw,`"recorded"`,`"healthy"`,1),
        strings.Replace(raw,`"state":"recorded"`,`"state":"recorded","state":"hold"`,1),
        strings.Replace(raw,`"daily_backup":"recorded_today"`,`"daily_backup":null`,1),
        strings.Replace(raw,`"state":"recorded"`,`"state":"recorded","restore_verified":true`,1),
        strings.Replace(raw,"1800000000","1800000001",1)}{
        if parseCloudController([]byte(bad),node,dep,manifest,now)!=nil{t.Fatal("bad accepted",bad)}
    }
    if parseCloudController([]byte(raw),node,dep,strings.Repeat("f",64),now)!=nil{t.Fatal("wrong binding")}
}
