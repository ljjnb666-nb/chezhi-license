package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExactDestinationDenial(t *testing.T) {
	var calls atomic.Int32
	p := &proxy{target:"admin.fixture.invalid:443", slots:make(chan struct{},1),
		connect:func(context.Context)(stream,error){calls.Add(1);t.Fatal("denied request reached connector");return stream{},nil}}
	for _, target := range []string{"foreign.invalid:443","admin.fixture.invalid:18447",
		"127.0.0.1:55439","admin.fixture.invalid:443/path","admin.fixture.invalid:443?x=1"} {
		r:=httptest.NewRequest(http.MethodConnect,target,nil)
		r.RemoteAddr="127.0.0.1:12345"
		w:=httptest.NewRecorder()
		p.ServeHTTP(w,r)
		if w.Code!=403 {t.Fatalf("unexpected status %d",w.Code)}
	}
	for _, change:=range []func(*http.Request){
		func(r *http.Request){r.RemoteAddr="192.0.2.1:12345"},
		func(r *http.Request){r.Method=http.MethodGet},
		func(r *http.Request){r.Host="foreign.invalid:443"},
		func(r *http.Request){r.ContentLength=1},
		func(r *http.Request){r.Header.Set("Proxy-Authorization","untrusted")},
	}{
		r:=httptest.NewRequest(http.MethodConnect,p.target,nil)
		r.RemoteAddr="127.0.0.1:12345"
		change(r)
		w:=httptest.NewRecorder()
		p.ServeHTTP(w,r)
		if w.Code!=403 {t.Fatalf("unexpected status %d",w.Code)}
	}
	if calls.Load()!=0 {t.Fatal("unexpected connector")}
}

func TestActualConnectPreservesBufferedBytes(t *testing.T) {
	p:=&proxy{target:"admin.fixture.invalid:443",slots:make(chan struct{},1),
		connect:func(ctx context.Context)(stream,error){
			a,b:=net.Pipe()
			go func(){defer b.Close();data:=make([]byte,5)
				if _,err:=io.ReadFull(b,data);err==nil {_,_=b.Write(data)}
			}()
			return stream{input:a,output:a,close:func(){a.Close()}},nil
		}}
	server:=httptest.NewServer(p)
	defer server.Close()
	conn,err:=net.DialTimeout("tcp",strings.TrimPrefix(server.URL,"http://"),time.Second)
	if err!=nil {t.Fatal(err)}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5*time.Second))
	// Bytes arriving with the CONNECT header must not be discarded on hijack.
	payload:=string([]byte{0,255,13,10,42})
	_,err=io.WriteString(conn,"CONNECT admin.fixture.invalid:443 HTTP/1.1\r\nHost: admin.fixture.invalid:443\r\n\r\n"+payload)
	if err!=nil {t.Fatal(err)}
	r:=bufio.NewReader(conn)
	resp,err:=http.ReadResponse(r,&http.Request{Method:http.MethodConnect})
	if err!=nil||resp.StatusCode!=200 {t.Fatalf("CONNECT rejected: %v",err)}
	got:=make([]byte,len(payload))
	if _,err:=io.ReadFull(r,got);err!=nil||string(got)!=payload {t.Fatal("buffered bytes lost",err)}
}

func TestConfigurationAndSSHBoundary(t *testing.T) {
	dir:=t.TempDir()
	file:=func(name string)string{
		path:=filepath.Join(dir,name)
		if err:=os.WriteFile(path,[]byte("fixture"),0600);err!=nil{t.Fatal(err)}
		return path
	}
	c:=config{host:"admin.fixture.invalid",ssh:file("ssh"),address:"192.0.2.10",
		user:"admin_relay",knownHosts:file("known hosts"),identity:file("key"),port:22,localPort:18449}
	if !c.valid(){t.Fatal("valid fixture denied")}
	args:=strings.Join(c.args()," ")
	for _,want:=range []string{"-F none","StrictHostKeyChecking=yes","GlobalKnownHostsFile=none",
		"IdentityAgent=none","ClearAllForwardings=yes","ForwardAgent=no","ProxyCommand=none",
		"PreferredAuthentications=publickey","-l admin_relay 192.0.2.10 "+remoteCommand}{
		if !strings.Contains(args,want){t.Fatal("missing fixed argument",want)}
	}
	for _,change:=range []func(*config){
		func(c *config){c.host=phoneHost},
		func(c *config){c.host="admin.fixture.invalid:443"},
		func(c *config){c.address="-oProxyCommand=unsafe"},
		func(c *config){c.user="root;echo"},
		func(c *config){c.localPort=80},
		func(c *config){c.knownHosts="relative"},
		func(c *config){c.identity=c.knownHosts},
	}{
		bad:=c;change(&bad)
		if bad.valid(){t.Fatal("invalid config accepted")}
	}
}
