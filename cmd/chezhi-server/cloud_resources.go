package main

import (
    "bytes"
    "encoding/json"
    "fmt"
    "io"
    "regexp"
    "time"
)

const cloudResourceLimit = 4096
const cloudResourceMax = uint64(1<<50)
const cloudResourceSchema = "chezhi.cloud.host-resources.v1"
var cloudNodePattern = regexp.MustCompile("^[0-9a-f]{32}$")

type cloudResourceView struct {
    Fresh bool
    Node, Sample, CPU, Memory, Disk, Uptime, Network string
}

func cloudObject(raw []byte, fields ...string) (map[string]json.RawMessage, bool) {
    d:=json.NewDecoder(bytes.NewReader(raw))
    token,err:=d.Token()
    if err!=nil || token!=json.Delim('{'){return nil,false}
    result:=map[string]json.RawMessage{}
    for d.More(){
        key,err:=d.Token()
        name,ok:=key.(string)
        if err!=nil || !ok || result[name]!=nil{return nil,false}
        var v json.RawMessage
        if d.Decode(&v)!=nil{return nil,false}
        result[name]=v
    }
    token,err=d.Token()
    if err!=nil || token!=json.Delim('}') || len(result)!=len(fields){return nil,false}
    if _,err=d.Token();err!=io.EOF{return nil,false}
    for _,k:=range fields{if result[k]==nil{return nil,false}}
    return result,true
}

func cloudValidNode(s string) bool {
    return cloudNodePattern.MatchString(s) && s!="00000000000000000000000000000000"
}

func cloudUint(raw json.RawMessage,max uint64)(uint64,bool){
    var n uint64
    if bytes.Equal(bytes.TrimSpace(raw),[]byte("null")) || json.Unmarshal(raw,&n)!=nil || n>max{return 0,false}
    return n,true
}

func cloudMetric(raw json.RawMessage,max uint64,format func(uint64)string)(string,bool){
    if bytes.Equal(bytes.TrimSpace(raw),[]byte("null")){return "未知",true}
    n,ok:=cloudUint(raw,max)
    if !ok{return "",false}
    return format(n),true
}

func cloudCapacity(raw json.RawMessage)(string,bool){
    if bytes.Equal(bytes.TrimSpace(raw),[]byte("null")){return "未知",true}
    o,ok:=cloudObject(raw,"total_bytes","available_bytes")
    if !ok{return "",false}
    total,t:=cloudUint(o["total_bytes"],cloudResourceMax)
    available,a:=cloudUint(o["available_bytes"],cloudResourceMax)
    if !t||!a||total==0||available>total{return "",false}
    return fmt.Sprintf("%.2f / %.2f GiB（可用 %.2f GiB）",float64(total-available)/(1<<30),float64(total)/(1<<30),float64(available)/(1<<30)),true
}

func cloudNetwork(raw json.RawMessage)(string,bool){
    if bytes.Equal(bytes.TrimSpace(raw),[]byte("null")){return "未知",true}
    o,ok:=cloudObject(raw,"receive_bytes_per_second","transmit_bytes_per_second")
    if !ok{return "",false}
    rx,r:=cloudUint(o["receive_bytes_per_second"],cloudResourceMax)
    tx,t:=cloudUint(o["transmit_bytes_per_second"],cloudResourceMax)
    if !r||!t{return "",false}
    return fmt.Sprintf("接收 %.2f KiB/s · 发送 %.2f KiB/s",float64(rx)/1024,float64(tx)/1024),true
}

func parseCloudResources(raw []byte,expected string,now time.Time)*cloudResourceView{
    if len(raw)>cloudResourceLimit || !cloudValidNode(expected){return nil}
    o,ok:=cloudObject(raw,"schema","node_id","sampled_at_unix","cpu_busy_basis_points","memory","root_disk","uptime_seconds","non_loopback_network")
    if !ok{return nil}
    var schema,node string
    if json.Unmarshal(o["schema"],&schema)!=nil || schema!=cloudResourceSchema ||
       json.Unmarshal(o["node_id"],&node)!=nil || node!=expected{return nil}
    unix,ok:=cloudUint(o["sampled_at_unix"],7258118400)
    if !ok||unix<946684800||int64(unix)>now.Unix(){return nil}
    cpu,c:=cloudMetric(o["cpu_busy_basis_points"],10000,func(n uint64)string{return fmt.Sprintf("%.2f%%",float64(n)/100)})
    mem,m:=cloudCapacity(o["memory"])
    disk,d:=cloudCapacity(o["root_disk"])
    up,u:=cloudMetric(o["uptime_seconds"],3155760000,func(n uint64)string{
        return fmt.Sprintf("%d 天 %d 小时 %d 分钟",n/86400,n/3600%24,n/60%60)})
    net,n:=cloudNetwork(o["non_loopback_network"])
    if !c||!m||!d||!u||!n{return nil}
    view:=&cloudResourceView{Node:node,Sample:time.Unix(int64(unix),0).UTC().Format("2006-01-02 15:04:05")+" UTC"}
    if now.Unix()-int64(unix)>180{return view}
    view.Fresh=true
    view.CPU,view.Memory,view.Disk,view.Uptime,view.Network=cpu,mem,disk,up,net
    return view
}
