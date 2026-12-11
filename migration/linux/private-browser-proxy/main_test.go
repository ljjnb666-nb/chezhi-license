package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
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

func TestTLSIsEndToEndAndNoAlternateTarget(t *testing.T) {
	// An actual TLS server sees the original HTTPS host. The proxy only
	// transports bytes; the browser/client independently verifies trust.
	origin:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.TLS==nil || r.Host!=strings.TrimPrefix(originHostForTest,"https://") {
			http.Error(w,"wrong origin",400);return
		}
		_,_=io.WriteString(w,"private-fixture")
	}))
	defer origin.Close()
	originURL,err:=url.Parse(origin.URL)
	if err!=nil {t.Fatal(err)}
	// httptest certificate covers example.com (and 127.0.0.1).
	p:=&proxy{target:"example.com:443",slots:make(chan struct{},2),
		connect:func(ctx context.Context)(stream,error){
			conn,err:=(&net.Dialer{}).DialContext(ctx,"tcp",originURL.Host)
			if err!=nil{return stream{},err}
			return stream{input:conn,output:conn,close:func(){conn.Close()}},nil
		}}
	edge:=httptest.NewServer(p)
	defer edge.Close()
	edgeURL,_:=url.Parse(edge.URL)
	pool:=x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	request:=func(roots *x509.CertPool, target string)(string,error){
		tr:=&http.Transport{Proxy:http.ProxyURL(edgeURL),TLSClientConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		c:=&http.Client{Transport:tr,Timeout:5*time.Second}
		res,err:=c.Get(target)
		if err!=nil{return "",err}
		defer res.Body.Close()
		body,err:=io.ReadAll(res.Body)
		if res.StatusCode!=200 {t.Fatalf("unexpected HTTP status %d",res.StatusCode)}
		return string(body),err
	}
	if body,err:=request(pool,"https://example.com/");err!=nil||body!="private-fixture"{t.Fatalf("TLS transit failed: %v",err)}
	if _,err:=request(x509.NewCertPool(),"https://example.com/");err==nil{t.Fatal("untrusted TLS accepted")}
	if _,err:=request(pool,"https://foreign.invalid/");err==nil{t.Fatal("alternate destination accepted")}
	t.Log("L4_BROWSER_CONNECT_END_TO_END_TLS PASS")
}

const originHostForTest="https://example.com"

func TestActualOpenSSHConfigParsing(t *testing.T) {
	// Run the actual local client in config-only mode, no SSH connection,
	// no host discovery and no key creation. The CI explicitly requires it.
	ssh,err:=exec.LookPath("ssh")
	if err!=nil {
		if os.Getenv("CHEZHI_REQUIRE_OPENSSH")=="1"{t.Fatal("OpenSSH unavailable")}
		t.Skip("OpenSSH not installed")
	}
	ssh,err=filepath.Abs(ssh)
	if err!=nil{t.Fatal(err)}
	dir:=t.TempDir()
	known,identity:=filepath.Join(dir,"known hosts"),filepath.Join(dir,"fixture key")
	for _,path:=range []string{known,identity}{
		if err:=os.WriteFile(path,[]byte("fixture"),0600);err!=nil{t.Fatal(err)}
	}
	c:=config{host:"admin.fixture.invalid",ssh:ssh,address:"192.0.2.10",user:"admin_relay",
		knownHosts:known,identity:identity,port:22,localPort:18449}
	args:=append([]string{"-G"},c.args()...)
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	raw,err:=exec.CommandContext(ctx,ssh,args...).Output()
	if err!=nil{t.Fatal("OpenSSH rejected fixed arguments",err)}
	settings:=map[string]string{}
	for _,line:=range strings.Split(strings.ReplaceAll(string(raw),"\r\n","\n"),"\n"){
		key,val,ok:=strings.Cut(line," ")
		if ok{settings[key]=val}
	}
	for key,want:=range map[string]string{"hostname":"192.0.2.10","user":"admin_relay",
		"stricthostkeychecking":"true","batchmode":"yes","identitiesonly":"yes",
		"forwardagent":"no","passwordauthentication":"no","kbdinteractiveauthentication":"no",
		"identityagent":"none","clearallforwardings":"yes"}{
		if got:=settings[key];got!=want && !(want=="true"&&got=="yes"){t.Fatalf("unexpected effective SSH setting %s=%q",key,got)}
	}
	t.Log("L4_BROWSER_ACTUAL_OPENSSH_CONFIG PASS")
}
