//go:build linux && cloud_admin_ui

package main

import (
    "bytes"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

func TestCloudResourcePublishedFixture(t *testing.T){
    directory:=os.Getenv("CHEZHI_CLOUD_RESOURCE_TEST_DIRECTORY")
    if directory==""{t.Skip("hosted cross-UID fixture")}
    if os.Geteuid()!=65532||os.Getegid()!=65532{t.Fatal("incorrect reader identity")}
    now:=time.Now()
    node:=strings.Repeat("b",32)
    v:=readCloudResources(directory,node,now)
    if v==nil||!v.Fresh||v.CPU==""||v.Memory==""||v.Uptime==""{t.Fatal("actual published sample")}
    if f,err:=os.OpenFile(filepath.Join(directory,"host-resources.json"),os.O_WRONLY,0);err==nil{f.Close();t.Fatal("reader can write snapshot")}
    if err:=os.WriteFile(filepath.Join(directory,"reader-write-probe"),[]byte("x"),0600);err==nil{t.Fatal("reader can create file")}
    if readCloudResources(directory,strings.Repeat("c",32),now)!=nil{t.Fatal("wrong node accepted")}
    view:=View{Production:true,Section:"server",Principal:Principal{Name:"admin",Role:"owner"},Ops:&opsView{Cloud:v}}
    var b bytes.Buffer
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    for _,want:=range []string{"宿主资源采样可用",v.CPU,v.Memory,v.Uptime,v.Sample}{if !strings.Contains(b.String(),want){t.Fatal("rendered resource missing",want)}}
    view.Ops.Cloud=readCloudResources(directory,node,now.Add(181*time.Second))
    b.Reset()
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    if !strings.Contains(b.String(),"采样已过期")||strings.Contains(b.String(),v.Memory){t.Fatal("stale metric displayed")}
    t.Log("U2_REAL_PUBLISH_CROSS_UID_READ_RENDER_AND_STALE_DENIAL PASS")
}
