package main

import (
    "bytes"
    "fmt"
    "strings"
    "testing"
    "time"
)

func TestCloudResourceContract(t *testing.T){
    node:=strings.Repeat("b",32)
    now:=time.Unix(1800000000,0)
    raw:=fmt.Sprintf(`{"schema":"chezhi.cloud.host-resources.v1","node_id":"%s","sampled_at_unix":1800000000,"cpu_busy_basis_points":0,"memory":{"total_bytes":2147483648,"available_bytes":1073741824},"root_disk":null,"uptime_seconds":86401,"non_loopback_network":{"receive_bytes_per_second":1024,"transmit_bytes_per_second":0}}`,node)
    v:=parseCloudResources([]byte(raw),node,now)
    if v==nil||!v.Fresh||v.CPU!="0.00%"||v.Disk!="未知"||!strings.Contains(v.Memory,"1.00 / 2.00")||!strings.Contains(v.Network,"1.00 KiB/s"){t.Fatal("valid sample",v)}
    stale:=parseCloudResources([]byte(raw),node,now.Add(181*time.Second))
    if stale==nil||stale.Fresh||stale.CPU!=""||stale.Memory!=""{t.Fatal("stale values")}
    for _,bad:=range []string{
        strings.Replace(raw,`"cpu_busy_basis_points":0`,`"cpu_busy_basis_points":10001`,1),
        strings.Replace(raw,`"cpu_busy_basis_points":0`,`"cpu_busy_basis_points":0,"cpu_busy_basis_points":1`,1),
        strings.Replace(raw,`"available_bytes":1073741824`,`"available_bytes":null`,1),
        strings.Replace(raw,`"available_bytes":1073741824`,`"available_bytes":9999999999`,1),
        strings.Replace(raw,`"root_disk":null`,`"root_disk":null,"private":"secret"`,1),
        strings.Replace(raw,"1800000000","1800000001",1),
        strings.Replace(raw,"host-resources.v1","host-resources.v2",1),
        strings.Replace(raw,`"root_disk":null,`,"",1),
        raw+"{}",
    }{if parseCloudResources([]byte(bad),node,now)!=nil{t.Fatal("bad sample accepted",bad)}}
    if parseCloudResources([]byte(raw),strings.Repeat("c",32),now)!=nil{t.Fatal("foreign node")}
    if parseCloudResources(bytes.Repeat([]byte(" "),4097),node,now)!=nil{t.Fatal("oversize")}
}
