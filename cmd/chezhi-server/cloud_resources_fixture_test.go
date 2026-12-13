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
    statusDir:=os.Getenv("CHEZHI_CLOUD_CONTROLLER_TEST_DIRECTORY")
    if statusDir==""{t.Fatal("controller fixture missing")}
    dep,manifest:=strings.Repeat("d",32),strings.Repeat("e",64)
    status:=readCloudController(statusDir,node,dep,manifest,now)
    if status==nil||!status.Fresh||status.Lifecycle!="安装已记录"||status.Backup!="今日备份已记录"{t.Fatal("controller observation",status)}
    if f,err:=os.OpenFile(filepath.Join(statusDir,"controller-status.json"),os.O_WRONLY,0);err==nil{f.Close();t.Fatal("reader can write controller status")}
    if readCloudController(statusDir,node,dep,strings.Repeat("f",64),now)!=nil{t.Fatal("wrong manifest accepted")}
    view.Ops.CloudController=status
    b.Reset()
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    for _,want:=range []string{"安装已记录","今日备份已记录","不代表实时服务健康"}{if !strings.Contains(b.String(),want){t.Fatal("controller display missing",want)}}
    view.Ops.CloudController=readCloudController(statusDir,node,dep,manifest,now.Add(181*time.Second))
    b.Reset()
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    if strings.Contains(b.String(),"今日备份已记录")||strings.Contains(b.String(),"安装已记录"){t.Fatal("stale controller values")}
    t.Log("U2_REAL_CONTROLLER_RECORDED_STATUS_CROSS_UID_RENDER PASS")
}
