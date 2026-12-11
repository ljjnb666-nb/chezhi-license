//go:build linux

// Cloud-only Unix socket transport candidate. No Docker, sudo, shell execution,
// dynamic destinations, HTTP parsing, credentials or TCP listeners.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	socketPath = "/run/chezhi-private-admin/relay.sock"
	command = "chezhi-admin-connect-v1"
	adminEndpoint = "127.0.0.1:18447"
	brokerUID = 65535
	limit = 60*time.Second
)

var errDenied = errors.New("private transport denied")

func peerUID(conn *net.UnixConn) (uint32,error) {
	raw,err:=conn.SyscallConn()
	if err!=nil{return 0,err}
	var cred *unix.Ucred
	var inner error
	if err:=raw.Control(func(fd uintptr){
		cred,inner=unix.GetsockoptUcred(int(fd),unix.SOL_SOCKET,unix.SO_PEERCRED)
	});err!=nil{return 0,err}
	if inner!=nil{return 0,inner}
	if cred==nil{return 0,errDenied}
	return cred.Uid,nil
}

func safeNode(path string, mode os.FileMode, uid,gid int, directory bool) bool {
	info,err:=os.Lstat(path)
	if err!=nil || info.Mode().Perm()!=mode {return false}
	if directory {
		if !info.IsDir(){return false}
	} else if info.Mode()&os.ModeSocket==0{return false}
	// The directory and socket are not writable by the SSH peer.
	var native unix.Stat_t
	return unix.Lstat(path,&native)==nil && int(native.Uid)==uid && int(native.Gid)==gid &&
		(native.Mode&unix.S_IFMT==unix.S_IFDIR)==directory &&
		(directory || native.Mode&unix.S_IFMT==unix.S_IFSOCK) &&
		native.Mode&07777==uint32(mode)
}

func listenPrivate(path string,uid,gid int) (*net.UnixListener,error) {
	if !safeNode(filepath.Dir(path),0750,uid,gid,true){return nil,errDenied}
	if _,err:=os.Lstat(path);!os.IsNotExist(err){return nil,errDenied}
	// Created initially with a restrictive process umask; group access
	// only after permission/ownership checks. No stale socket replacement.
	listener,err:=net.ListenUnix("unix",&net.UnixAddr{Name:path,Net:"unix"})
	if err!=nil{return nil,err}
	if err=os.Chmod(path,0660);err!=nil || !safeNode(path,0660,uid,gid,false){
		listener.Close()
		return nil,errDenied
	}
	return listener,nil
}

type halfConn interface {
	net.Conn
	CloseWrite() error
}

func bridge(a,b halfConn, deadline time.Time) {
	defer a.Close()
	defer b.Close()
	if a.SetDeadline(deadline)!=nil || b.SetDeadline(deadline)!=nil{return}
	done:=make(chan struct{})
	go func(){
		defer close(done)
		if _,err:=io.Copy(b,a);err!=nil{a.Close();b.Close();return}
		_ = b.CloseWrite()
	}()
	if _,err:=io.Copy(a,b);err!=nil{a.Close();b.Close()} else {_ = a.CloseWrite()}
	<-done
}

type dialer func() (*net.TCPConn,error)

func serveOne(conn *net.UnixConn,approved uint32,dial dialer) {
	defer conn.Close()
	uid,err:=peerUID(conn)
	if err!=nil || uid!=approved{return}
	upstream,err:=dial()
	if err!=nil{return}
	bridge(conn,upstream,time.Now().Add(limit))
}

func serve(listener *net.UnixListener, approved uint32, dial dialer) error {
	slots:=make(chan struct{},4)
	for {
		conn,err:=listener.AcceptUnix()
		if err!=nil{return err}
		select {
		case slots<-struct{}{}:
			go func(c *net.UnixConn){defer func(){<-slots}();serveOne(c,approved,dial)}(conn)
		default:
			conn.Close()
		}
	}
}

func broker(peer string) error {
	uid,err:=strconv.ParseUint(peer,10,32)
	if err!=nil || strconv.FormatUint(uid,10)!=peer || uid<1000 || uid>=65534 ||
		os.Geteuid()!=brokerUID || os.Getegid()==0 || os.Getegid()>=65534 {
		return errDenied
	}
	unix.Umask(0077)
	listener,err:=listenPrivate(socketPath,brokerUID,os.Getegid())
	if err!=nil{return err}
	defer listener.Close()
	// Docker stops the broker first. Close our own listener before exiting
	// so a normal stop cannot leave a stale socket. SIGKILL remains HOLD.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	stop := context.AfterFunc(ctx, func(){ _ = listener.Close() })
	defer stop()
	err = serve(listener,uint32(uid),func()(*net.TCPConn,error){
		conn,err:=net.DialTimeout("tcp4",adminEndpoint,3*time.Second)
		if err!=nil{return nil,err}
		return conn.(*net.TCPConn),nil
	})
	if ctx.Err()!=nil && errors.Is(err,net.ErrClosed){return nil}
	return err
}

func connect(path string,expectedUID int,original string,in io.Reader,out io.Writer) error {
	if original!=command || os.Geteuid()<1000 || os.Geteuid()>=65534 ||
		os.Geteuid()==expectedUID || os.Getegid()==0 || os.Getegid()>=65534{return errDenied}
	if !safeNode(filepath.Dir(path),0750,expectedUID,os.Getegid(),true) ||
		!safeNode(path,0660,expectedUID,os.Getegid(),false){return errDenied}
	raw,err:=net.DialTimeout("unix",path,3*time.Second)
	if err!=nil{return err}
	conn:=raw.(*net.UnixConn)
	defer conn.Close()
	uid,err:=peerUID(conn)
	if err!=nil || uid!=uint32(expectedUID){return errDenied}
	if err:=conn.SetDeadline(time.Now().Add(limit));err!=nil{return err}
	go func(){
		if _,err:=io.Copy(conn,in);err!=nil{conn.Close();return}
		_ = conn.CloseWrite()
	}()
	_,err=io.Copy(out,conn)
	return err
}

func main(){
	var err error
	switch{
	case len(os.Args)==3 && os.Args[1]=="serve":
		err=broker(os.Args[2])
	case len(os.Args)==2 && os.Args[1]=="connect":
		// Socket deadlines cannot unblock a stalled stdio pipe. This
		// one-shot process is deliberately bounded by a hard watchdog.
		timer:=time.AfterFunc(limit+5*time.Second,func(){os.Exit(1)})
		err=connect(socketPath,brokerUID,os.Getenv("SSH_ORIGINAL_COMMAND"),os.Stdin,os.Stdout)
		timer.Stop()
	default:
		err=errDenied
	}
	if err!=nil{fmt.Fprintln(os.Stderr,"private admin transport unavailable");os.Exit(1)}
}
