//go:build linux

package main

import (
    "io"
    "os"
    "syscall"
    "time"
)

const cloudMetricsDirectory="/run/chezhi-cloud-metrics"

func readCloudSnapshot(directory,name string,owner uint32)[]byte{
    dir,err:=syscall.Open(directory,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
    if err!=nil{return nil}
    defer syscall.Close(dir)
    var ds syscall.Stat_t
    if syscall.Fstat(dir,&ds)!=nil || ds.Uid!=owner || ds.Gid!=65532 || ds.Mode&07777!=0750{return nil}
    fd,err:=syscall.Openat(dir,name,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
    if err!=nil{return nil}
    f:=os.NewFile(uintptr(fd),"cloud-resource-snapshot")
    defer f.Close()
    var before,after syscall.Stat_t
    if syscall.Fstat(fd,&before)!=nil || before.Mode&syscall.S_IFMT!=syscall.S_IFREG ||
       before.Uid!=owner || before.Gid!=65532 || before.Mode&07777!=0640 || before.Nlink!=1 ||
       before.Size<=0 || before.Size>cloudResourceLimit{return nil}
    raw,err:=io.ReadAll(io.LimitReader(f,cloudResourceLimit+1))
    if err!=nil || syscall.Fstat(fd,&after)!=nil || before.Dev!=after.Dev || before.Ino!=after.Ino || before.Size!=after.Size ||
       before.Mode!=after.Mode || before.Uid!=after.Uid || before.Gid!=after.Gid || before.Nlink!=after.Nlink ||
       before.Mtim!=after.Mtim || before.Ctim!=after.Ctim || int64(len(raw))!=before.Size{return nil}
    return raw
}

func readCloudResources(directory,expected string,now time.Time)*cloudResourceView{
    return parseCloudResources(readCloudSnapshot(directory,"host-resources.json",65530),expected,now)
}

func readCloudController(directory,node,deployment,manifest string,now time.Time)*cloudControllerView{
    return parseCloudController(readCloudSnapshot(directory,"controller-status.json",0),node,deployment,manifest,now)
}

func loadCloudController(now time.Time)*cloudControllerView{
    return readCloudController("/run/chezhi-cloud-controller-status",os.Getenv("CHEZHI_CLOUD_OPS_NODE_ID"),
        os.Getenv("CHEZHI_CLOUD_OPS_DEPLOYMENT_ID"),os.Getenv("CHEZHI_CLOUD_OPS_MANIFEST_SHA256"),now)
}

func loadCloudResources(now time.Time)*cloudResourceView{
    return readCloudResources(cloudMetricsDirectory,os.Getenv("CHEZHI_CLOUD_OPS_NODE_ID"),now)
}
func loadCloudRuntime(now time.Time)*cloudRuntimeView{
    return parseCloudRuntime(readCloudSnapshot("/run/chezhi-cloud-runtime-status","runtime-status.json",0),
        os.Getenv("CHEZHI_CLOUD_OPS_NODE_ID"),os.Getenv("CHEZHI_CLOUD_OPS_DEPLOYMENT_ID"),
        os.Getenv("CHEZHI_CLOUD_OPS_MANIFEST_SHA256"),now)
}

func loadCloudOpsEntry(now time.Time)*cloudOpsEntryView{
    return parseCloudOpsEntry(readCloudSnapshot("/run/chezhi-cloud-controller-status",cloudOpsEntryFile,0),
        os.Getenv("CHEZHI_CLOUD_OPS_NODE_ID"),os.Getenv("CHEZHI_CLOUD_OPS_DEPLOYMENT_ID"),
        os.Getenv("CHEZHI_CLOUD_OPS_MANIFEST_SHA256"),now)
}
