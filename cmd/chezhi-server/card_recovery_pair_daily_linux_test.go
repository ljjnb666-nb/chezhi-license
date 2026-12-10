//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDailyPairSchedulingAndPreservation(t *testing.T){
	root:=t.TempDir()
	if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
	now:=time.Now().UTC().Truncate(time.Second)
	calls:=0
	create:=func(id string)error{
		calls++
		_,err:=publishRecoveryPair(context.Background(),root,id,"fixture",func(_ context.Context,path string)([]byte,error){
			return []byte("opaque fixture"),writePairFile(path,[]byte("ordinary fixture"))
		},func(context.Context,string)error{return nil})
		return err
	}
	result,err:=runDailyPair(root,"fixture",now,create)
	if err!=nil||result!="PAIRED_DAILY_CREATED"||calls!=1{t.Fatal(result,calls,err)}
	result,err=runDailyPair(root,"fixture",now,create)
	if err!=nil||result!="PAIRED_DAILY_ALREADY_VERIFIED"||calls!=1{t.Fatal("duplicate day",result,calls,err)}
	plan,err:=planDailyPair(root,now)
	if err!=nil||plan.count!=1||plan.existing==""{t.Fatal(plan,err)}
	if _,err:=runDailyPair(root,"fixture",now.Add(-24*time.Hour),create);err==nil{t.Fatal("rollback accepted")}
	lock,err:=os.OpenFile(filepath.Join(root,".daily.lock"),os.O_WRONLY,0600)
	if err!=nil{t.Fatal(err)}
	if err:=unix.Flock(int(lock.Fd()),unix.LOCK_EX|unix.LOCK_NB);err!=nil{t.Fatal(err)}
	if _,err:=runDailyPair(root,"fixture",now,create);err==nil{t.Fatal("concurrent lock accepted")}
	lock.Close()
	path:=filepath.Join(root,plan.existing,"vault.archive")
	if err:=os.WriteFile(path,[]byte("corrupt"),0600);err!=nil{t.Fatal(err)}
	if _,err:=runDailyPair(root,"fixture",now,create);err==nil{t.Fatal("corrupted pair accepted")}
	if calls!=1{t.Fatal("corrupt daily pair replaced")}
	if err:=os.Mkdir(filepath.Join(root,".partial-fixture"),0700);err!=nil{t.Fatal(err)}
	if _,err:=runDailyPair(root,"fixture",now.Add(24*time.Hour),create);err==nil{t.Fatal("partial directory accepted")}
	if calls!=1{t.Fatal("partial directory caused retry")}
	if _,err:=os.Stat(path);err!=nil{t.Fatal("existing backup lost",err)}
}
func TestDailyPairCapacityHold(t *testing.T){
	root:=t.TempDir();if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
	now:=time.Now().UTC().Truncate(time.Second)
	for i:=1;i<=35;i++{
		id:=now.AddDate(0,0,-i).Format("20060102T150405Z")+"-0123456789abcdef"
		if err:=os.Mkdir(filepath.Join(root,id),0700);err!=nil{t.Fatal(err)}
	}
	_,err:=runDailyPair(root,"fixture",now,func(string)error{return errors.New("unexpected create")})
	if err==nil||!strings.Contains(err.Error(),"retention HOLD"){t.Fatal(err)}
	entries,err:=os.ReadDir(root)
	if err!=nil||len(entries)!=36{t.Fatal("unexpected removal",len(entries),err)}
}
