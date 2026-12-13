//go:build linux

package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivateSocketOwnershipAndNoReplacement(t *testing.T){
	dir:=t.TempDir()
	if err:=os.Chmod(dir,0750);err!=nil{t.Fatal(err)}
	path:=filepath.Join(dir,"relay.sock")
	l,err:=listenPrivate(path,os.Geteuid(),os.Getegid())
	if err!=nil{t.Fatal(err)}
	defer l.Close()
	if !safeNode(path,0660,os.Geteuid(),os.Getegid(),false){t.Fatal("socket policy")}
	if other,err:=listenPrivate(path,os.Geteuid(),os.Getegid());err==nil{other.Close();t.Fatal("existing socket replaced")}
	if err:=os.Chmod(dir,0770);err!=nil{t.Fatal(err)}
	if safeNode(dir,0750,os.Geteuid(),os.Getegid(),true){t.Fatal("writable directory accepted")}
	if err:=os.Chmod(dir,0750);err!=nil{t.Fatal(err)}
	link:=filepath.Join(dir,"alias")
	if err:=os.Symlink(path,link);err!=nil{t.Fatal(err)}
	if safeNode(link,0660,os.Geteuid(),os.Getegid(),false){t.Fatal("symlink accepted")}
}

func TestPrivateSocketPeerAndByteTransit(t *testing.T){
	dir:=t.TempDir()
	if err:=os.Chmod(dir,0750);err!=nil{t.Fatal(err)}
	path:=filepath.Join(dir,"relay.sock")
	l,err:=listenPrivate(path,os.Geteuid(),os.Getegid())
	if err!=nil{t.Fatal(err)}
	defer l.Close()
	upstream,err:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)})
	if err!=nil{t.Fatal(err)}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(5*time.Second))
	var calls atomic.Int32
	dial:=func()(*net.TCPConn,error){calls.Add(1);return net.DialTCP("tcp4",nil,upstream.Addr().(*net.TCPAddr))}
	client:=func(approved uint32)*net.UnixConn{
		t.Helper()
		go func(){conn,err:=l.AcceptUnix();if err==nil{serveOne(conn,approved,dial)}}()
		c,err:=net.DialUnix("unix",nil,&net.UnixAddr{Name:path,Net:"unix"})
		if err!=nil{t.Fatal(err)}
		_ = c.SetDeadline(time.Now().Add(5*time.Second))
		uid,err:=peerUID(c)
		if err!=nil||uid!=uint32(os.Geteuid()){c.Close();t.Fatal("unexpected broker peer")}
		return c
	}
	bad:=client(uint32(os.Geteuid())+1)
	if _,err:=bad.Read(make([]byte,1));err!=io.EOF{bad.Close();t.Fatal("wrong peer not closed",err)}
	bad.Close()
	if calls.Load()!=0{t.Fatal("wrong peer reached TCP upstream")}
	payload:=[]byte{0,255,13,10,22}
	result:=make(chan error,1)
	go func(){
		c,err:=upstream.AcceptTCP()
		if err!=nil{result<-err;return}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5*time.Second))
		data,err:=io.ReadAll(c)
		if err==nil&&!bytes.Equal(data,payload){err=io.ErrUnexpectedEOF}
		if err==nil{_,err=c.Write(payload)}
		result<-err
	}()
	good:=client(uint32(os.Geteuid()))
	defer good.Close()
	if _,err:=good.Write(payload);err!=nil{t.Fatal(err)}
	if err:=good.CloseWrite();err!=nil{t.Fatal(err)}
	got,err:=io.ReadAll(good)
	if err!=nil||!bytes.Equal(got,payload){t.Fatal("byte transit",err)}
	if err:=<-result;err!=nil{t.Fatal(err)}
	if calls.Load()!=1{t.Fatal("unexpected dial count")}
	t.Log("L4_PRIVATE_UNIX_PEER_AND_FIXED_TRANSIT PASS")
}
