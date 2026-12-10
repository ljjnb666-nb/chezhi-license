package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudManagementHost(t *testing.T) {
	for _, host := range []string{"admin.example.invalid", edgeHost} {
		if !validManagementHost(host) { t.Fatal("valid DNS hostname rejected") }
	}
	for _, host := range []string{"", "localhost", "127.0.0.1", "::1", "*.example.invalid", "https://admin.example.invalid", "admin.example.invalid:443", "Admin.example.invalid", "admin.example.invalid.", "-admin.example.invalid", "a..b"} {
		if validManagementHost(host) { t.Fatal("invalid DNS hostname accepted", host) }
	}
	const configured = "admin.fixture.invalid"
	g := &gate{host: configured, verify: func(_ context.Context, token string) bool { return token == "fixture-only" },
		proxy: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }), budget: make(chan struct{}, 1)}
	for _, tt := range []struct{host, origin string; status int}{
		{configured, "https://"+configured, 200},
		{edgeHost, "https://"+configured, 404},
		{configured, "https://"+edgeHost, 403},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://"+tt.host+"/login", strings.NewReader("fixture=1"))
		req.URL.Scheme, req.URL.Host = "", ""
		req.Header.Set("Origin", tt.origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cf-Access-Jwt-Assertion", "fixture-only")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code != tt.status { t.Fatalf("host/origin boundary: got %d want %d", w.Code, tt.status) }
	}
}

func TestPrivateAccessConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.conf")
	valid := "fixture-team\n"+strings.Repeat("a",64)+"\noperator@example.invalid\n"
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value),0600); err != nil { t.Fatal(err) }
	}
	write(valid)
	team, audience, email, err := readAccessConfig(path)
	if err != nil || team != "fixture-team" || audience != strings.Repeat("a",64) || email != "operator@example.invalid" {
		t.Fatal("valid private configuration rejected")
	}
	if _,_,_,err := readAccessConfig("access.conf"); err == nil { t.Fatal("relative path accepted") }
	if err := os.Chmod(path,0644); err != nil { t.Fatal(err) }
	if _,_,_,err := readAccessConfig(path); err == nil { t.Fatal("public file accepted") }
	if err := os.Chmod(path,0600); err != nil { t.Fatal(err) }
	link := filepath.Join(dir,"link")
	if err := os.Symlink(path,link); err != nil { t.Fatal(err) }
	if _,_,_,err := readAccessConfig(link); err == nil { t.Fatal("symlink accepted") }
	for _, value := range []string{"",valid+"extra\n"," "+valid, strings.ReplaceAll(valid,"\n","\r\n"),valid+"\x00",strings.Repeat("a",1025)} {
		write(value)
		if _,_,_,err := readAccessConfig(path); err == nil { t.Fatal("malformed configuration accepted") }
	}
}
