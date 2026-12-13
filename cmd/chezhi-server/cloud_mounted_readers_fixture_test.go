//go:build linux && cloud_admin_ui

package main

import (
    "bytes"
    "os"
    "path/filepath"
    "strings"
    "syscall"
    "testing"
    "time"
)

func TestCloudMountedReadersFixture(t *testing.T) {
    if os.Getenv("CHEZHI_CLOUD_MOUNT_TEST")!="1" {t.Skip("disposable Docker fixture")}
    if os.Geteuid()!=65532 || os.Getegid()!=65532 {t.Fatal("unexpected runtime identity")}
    for dir,name:=range map[string]string{
        "/run/chezhi-cloud-metrics":"host-resources.json",
        "/run/chezhi-cloud-controller-status":"controller-status.json",
        "/run/chezhi-cloud-runtime-status":"runtime-status.json",
    } {
        var fs syscall.Statfs_t
        // Linux ST_RDONLY=1; check the filesystem flag independently of
        // the UID/GID denial, so a writable mount cannot pass this fixture.
        if err:=syscall.Statfs(dir,&fs);err!=nil || fs.Flags&1==0 {t.Fatal("not a readonly bind",dir,err)}
        if f,err:=os.OpenFile(filepath.Join(dir,name),os.O_WRONLY,0);err==nil {
            f.Close()
            t.Fatal("snapshot writable",dir)
        }
        if err:=os.WriteFile(filepath.Join(dir,"write-probe"),[]byte("x"),0600);err==nil {t.Fatal("directory writable",dir)}
    }
    for _,p:=range []string{"/run/docker.sock","/var/run/docker.sock","/etc/chezhi/cloud-runtime-binding.json","/var/lib/chezhi/controller"}{
        if _,err:=os.Lstat(p);!os.IsNotExist(err){t.Fatal("unexpected privileged resource",p,err)}
    }
    now:=time.Now()
    r,c,s:=loadCloudResources(now),loadCloudController(now),loadCloudRuntime(now)
    if r==nil||!r.Fresh||r.CPU==""||r.Memory=="" {t.Fatal("resource read",r)}
    if c==nil||!c.Fresh||c.Lifecycle!="安装已记录"||c.Backup!="今日备份已记录" {t.Fatal("controller read",c)}
    if s==nil||!s.Fresh||len(s.Rows)!=5||s.Rows[0].Health!="Docker 健康检查通过"||
        s.Rows[4].State!="异常退出" {t.Fatal("runtime read",s)}
    entry:=loadCloudOpsEntry(now)
    if entry==nil||entry.URL!="https://127.0.0.1:19090/"{t.Fatal("trusted entry read",entry)}
    if f,err:=os.OpenFile("/run/chezhi-cloud-controller-status/"+cloudOpsEntryFile,os.O_WRONLY,0);err==nil{f.Close();t.Fatal("entry writable")}
    if loadCloudOpsEntry(now.Add(2*time.Hour))!=nil{t.Fatal("expired entry accepted")}
    view:=View{Production:true,Section:"server",Principal:Principal{Name:"admin",Role:"owner"},Ops:&opsView{Cloud:r,CloudController:c,CloudRuntime:s,CloudOpsEntry:entry}}
    var b bytes.Buffer
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    for _,want:=range []string{"宿主资源采样可用",r.Memory,"安装已记录","今日备份已记录","Docker 健康检查通过","异常退出","未配置健康检查",`href="https://127.0.0.1:19090/"`}{
        if !strings.Contains(b.String(),want){t.Fatal("render missing",want)}
    }
    stale:=now.Add(181*time.Second)
    view.Ops.Cloud,view.Ops.CloudController,view.Ops.CloudRuntime=loadCloudResources(stale),loadCloudController(stale),loadCloudRuntime(stale)
    b.Reset()
    if err:=page.Execute(&b,view);err!=nil{t.Fatal(err)}
    for _,bad:=range []string{r.Memory,"安装已记录","今日备份已记录","Docker 健康检查通过","异常退出"}{
        if strings.Contains(b.String(),bad){t.Fatal("stale rendered",bad)}
    }
    t.Setenv("CHEZHI_CLOUD_OPS_NODE_ID",strings.Repeat("c",32))
    if loadCloudResources(now)!=nil||loadCloudController(now)!=nil||loadCloudRuntime(now)!=nil {t.Fatal("foreign node accepted")}
    t.Setenv("CHEZHI_CLOUD_OPS_NODE_ID",strings.Repeat("b",32))
    t.Setenv("CHEZHI_CLOUD_OPS_MANIFEST_SHA256",strings.Repeat("f",64))
    if loadCloudController(now)!=nil||loadCloudRuntime(now)!=nil||loadCloudResources(now)==nil {t.Fatal("manifest isolation")}
    if loadCloudOpsEntry(now)!=nil{t.Fatal("entry foreign manifest accepted")}
    t.Log("U5_REAL_DOCKER_READONLY_OPS_ENTRY_CUSTODY_AND_EXPIRY PASS")
    t.Log("U3_REAL_DOCKER_READONLY_THREE_MOUNTS_RENDER_AND_STALE_DENIAL PASS")
}
