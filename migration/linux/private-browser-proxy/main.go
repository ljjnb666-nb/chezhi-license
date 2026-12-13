// Cloud administrator browser transport candidate; no system proxy changes.
// TLS is never terminated here. The only remote command must be installed and
// reviewed separately as a restricted SSH endpoint. Do not grant Docker access.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"strconv"
	"strings"
	"time"
)

const remoteCommand = "chezhi-admin-connect-v1"
const tunnelLimit = 65 * time.Second
const phoneHost = "admin.082515.online"

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var sshUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validHost(host string) bool {
	if len(host) > 253 || host == phoneHost || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

type config struct {
	host, ssh, address, user, knownHosts, identity string
	port, localPort int
}

func safeFile(path string) bool {
	// Only explicit existing regular files; avoid OpenSSH config expansion.
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n\x00\"%$") || filepath.Clean(path) != path {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func (c config) valid() bool {
	return validHost(c.host) && sshUser.MatchString(c.user) && net.ParseIP(c.address) != nil &&
		c.port >= 1 && c.port <= 65535 && c.localPort >= 1024 && c.localPort <= 65535 &&
		safeFile(c.ssh) && safeFile(c.knownHosts) && safeFile(c.identity) &&
		c.ssh != c.identity && c.ssh != c.knownHosts && c.identity != c.knownHosts
}

func (c config) args() []string {
	// Use only trusted explicit OpenSSH, not user configuration or agent.
	// Quoted option value allows a known_hosts path containing spaces.
	known := "UserKnownHostsFile=\""+filepath.ToSlash(c.knownHosts)+"\""
	return []string{"-F", "none", "-T", "-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "StrictHostKeyChecking=yes", "-o", known,
		"-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no",
		"-o", "VerifyHostKeyDNS=no", "-o", "CheckHostIP=no",
		"-o", "ProxyCommand=none", "-o", "ProxyJump=none",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
		"-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
		"-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
		"-o", "PreferredAuthentications=publickey", "-o", "ConnectTimeout=5",
		"-o", "ConnectionAttempts=1", "-p", strconv.Itoa(c.port),
		"-i", c.identity, "-l", c.user, c.address, remoteCommand}
}

type stream struct {
	input io.WriteCloser
	output io.ReadCloser
	close func()
}

type connector func(context.Context) (stream, error)

func (c config) connect(ctx context.Context) (stream, error) {
	cmd := exec.CommandContext(ctx, c.ssh, c.args()...)
	cmd.Stderr = io.Discard
	input, err := cmd.StdinPipe()
	if err != nil {
		return stream{}, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return stream{}, err
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		output.Close()
		return stream{}, err
	}
	var once sync.Once
	return stream{input:input, output:output, close:func(){
		once.Do(func(){
			input.Close()
			output.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
	}}, nil
}

type proxy struct {
	target string
	connect connector
	slots chan struct{}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Never support general HTTP proxying, userinfo, alternate ports or
	// destinations, even if the request is sent by a local process.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() ||
		r.Method != http.MethodConnect || r.RequestURI != p.target ||
		r.Host != p.target || r.URL.Host != p.target || r.URL.User != nil ||
		r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.Fragment != "" ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Upgrade")) != 0 {
		http.Error(w, "private management destination denied", http.StatusForbidden)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func(){ <-p.slots }()
	default:
		http.Error(w, "private transport busy", http.StatusServiceUnavailable)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "private transport unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tunnelLimit)
	defer cancel()
	remote, err := p.connect(ctx)
	if err != nil {
		http.Error(w, "private transport unavailable", http.StatusBadGateway)
		return
	}
	defer remote.close()
	local, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer local.Close()
	// A canceled request or deadline must unblock both the SSH pipes
	// and the hijacked TCP socket; HTTP server timeouts no longer apply.
	stop := context.AfterFunc(ctx, func(){
		_ = local.Close()
		_ = remote.input.Close()
		_ = remote.output.Close()
	})
	defer stop()
	if local.SetDeadline(time.Now().Add(tunnelLimit)) != nil {
		return
	}
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
		return
	}
	done := make(chan struct{})
	go func(){
		defer close(done)
		_, err := io.Copy(remote.input, buffered)
		_ = remote.input.Close()
		if err != nil {
			cancel()
		}
	}()
	_, _ = io.Copy(local, remote.output)
	// Cancel first so the process and both pipes cannot outlive the tunnel.
	cancel()
	_ = local.Close()
	_ = remote.input.Close()
	_ = remote.output.Close()
	<-done
}

func run(c config) error {
	if !c.valid() {
		return errors.New("invalid private browser configuration")
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(c.localPort)))
	if err != nil {
		return errors.New("private browser listener unavailable")
	}
	defer listener.Close()
	p := &proxy{target:c.host+":443",connect:c.connect,slots:make(chan struct{},4)}
	server := &http.Server{Handler:p, ReadHeaderTimeout:3*time.Second, ReadTimeout:5*time.Second,
		WriteTimeout:5*time.Second, IdleTimeout:5*time.Second, MaxHeaderBytes:4096}
	return server.Serve(listener)
}

func main() {
	var c config
	flag.StringVar(&c.host,"admin-host","","exact private management TLS hostname")
	flag.StringVar(&c.ssh,"ssh-client","","absolute path to independently trusted OpenSSH executable")
	flag.StringVar(&c.address,"ssh-address","","fixed approved SSH IP")
	flag.StringVar(&c.user,"ssh-user","","restricted SSH identity")
	flag.StringVar(&c.knownHosts,"known-hosts","","independently provisioned host-key file")
	flag.StringVar(&c.identity,"identity","","dedicated SSH private key path")
	flag.IntVar(&c.port,"ssh-port",22,"approved SSH port")
	flag.IntVar(&c.localPort,"local-port",18449,"local loopback proxy port")
	flag.Parse()
	if flag.NArg()!=0 || run(c)!=nil {
		fmt.Fprintln(os.Stderr,"private browser transport unavailable")
		os.Exit(1)
	}
}
