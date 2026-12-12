//go:build linux

package main

import (
    "io"
    "os"
    "syscall"
    "time"
)

const cloudMetricsDirectory="/run/chezhi-cloud-metrics"

func readCloudResources(directory,expected string,now time.Time)*cloudResourceView{
    if !cloudValidNode(expected){return nil}
    dir,err:=syscall.Open(directory,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
    if err!=nil{return nil}
    defer syscall.Close(dir)
    var ds syscall.Stat_t
    if syscall.Fstat(dir,&ds)!=nil || ds.Uid!=65530 || ds.Gid!=65532 || ds.Mode&07777!=0750{return nil}
    fd,err:=syscall.Openat(dir,"host-resources.json",syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
    if err!=nil{return nil}
    f:=os.NewFile(uintptr(fd),"cloud-resource-snapshot")
    defer f.Close()
    var before,after syscall.Stat_t
    if syscall.Fstat(fd,&before)!=nil || before.Mode&syscall.S_IFMT!=syscall.S_IFREG ||
       before.Uid!=65530 || before.Gid!=65532 || before.Mode&07777!=0640 || before.Nlink!=1 ||
       before.Size<=0 || before.Size>cloudResourceLimit{return nil}
    raw,err:=io.ReadAll(io.LimitReader(f,cloudResourceLimit+1))
    if err!=nil || syscall.Fstat(fd,&after)!=nil || before.Dev!=after.Dev || before.Ino!=after.Ino || before.Size!=after.Size ||
       before.Mode!=after.Mode || before.Uid!=after.Uid || before.Gid!=after.Gid || before.Nlink!=after.Nlink ||
       before.Mtim!=after.Mtim || before.Ctim!=after.Ctim || int64(len(raw))!=before.Size{return nil}
    return parseCloudResources(raw,expected,now)
}

func loadCloudResources(now time.Time)*cloudResourceView{
    return readCloudResources(cloudMetricsDirectory,os.Getenv("CHEZHI_CLOUD_OPS_NODE_ID"),now)
}
