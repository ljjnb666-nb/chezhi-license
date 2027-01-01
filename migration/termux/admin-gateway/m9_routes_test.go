package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestM9RouteRequiresVerifiedAccessAndStaysReadOnly(t *testing.T) {
	calls := 0
	gate := &gate{verify: func(_ context.Context, token string) bool { return token == "fixture-valid" }, proxy: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }), budget: make(chan struct{}, 1)}
	cases := []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/?view=server", "", 403},
		{"GET", "/?view=server&ops_hours=24&ops_event=dns", "fixture-valid", 200},
		{"GET", "/server.webmanifest", "fixture-invalid", 403},
		{"GET", "/server.webmanifest", "fixture-valid", 200},
		{"POST", "/?view=server", "fixture-valid", 404},
		{"GET", "/?view=server&path=/private", "fixture-valid", 404},
		{"GET", "/backup", "fixture-valid", 404},
		{"GET", "/export", "fixture-valid", 404},
		{"GET", "/?view=server&view=server", "fixture-valid", 404},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = edgeHost
		r.TLS = &tls.ConnectionState{}
		if c.token != "" {
			r.Header.Set("Cf-Access-Jwt-Assertion", c.token)
		}
		rw := httptest.NewRecorder()
		gate.ServeHTTP(rw, r)
		if rw.Code != c.want {
			t.Errorf("%s %s: %d want %d", c.method, c.path, rw.Code, c.want)
		}
	}
	if calls != 2 {
		t.Fatalf("proxied %d requests", calls)
	}
}

func TestClientReleasePostRequiresExactRouteAccessAndOrigin(t *testing.T) {
	calls := 0
	g := &gate{verify: func(_ context.Context, token string) bool { return token == "fixture-valid" },
		proxy: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }), budget: make(chan struct{}, 1)}
	for _, tc := range []struct {
		path, token, origin string
		want                int
	}{
		{"/?view=client-releases", "fixture-valid", "https://" + edgeHost, 200},
		{"/?view=client-releases", "", "https://" + edgeHost, 403},
		{"/?view=client-releases", "fixture-valid", "https://example.invalid", 403},
		{"/?view=client-releases&other=yes", "fixture-valid", "https://" + edgeHost, 404},
	} {
		r := httptest.NewRequest("POST", tc.path, nil)
		r.Host, r.TLS = edgeHost, &tls.ConnectionState{}
		r.Header.Set("Cf-Access-Jwt-Assertion", tc.token)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	if calls != 1 {
		t.Fatalf("proxied %d client-release writes", calls)
	}
}


func TestOfflineIssuanceRouteRequiresExactQueryAndAccess(t *testing.T) {
	calls:=0
	g:=&gate{verify:func(_ context.Context, token string)bool{return token=="fixture-valid"},
		proxy:http.HandlerFunc(func(http.ResponseWriter,*http.Request){calls++}),budget:make(chan struct{},1)}
	for _,tc:=range []struct{method,path,token,origin string;want int}{
		{"GET","/?view=offline-activation","fixture-valid","",200},
		{"POST","/?view=offline-activation","fixture-valid","https://"+edgeHost,200},
		{"GET","/?view=offline-activation","","",403},
		{"POST","/?view=offline-activation","fixture-valid","https://foreign.invalid",403},
		{"POST","/?view=offline-activation&view=cards","fixture-valid","https://"+edgeHost,404},
		{"GET","/?view=offline-activation&q=x","fixture-valid","",404},
		{"POST","/?view=%6fffline-activation","fixture-valid","https://"+edgeHost,404},
	}{
		r:=httptest.NewRequest(tc.method,tc.path,nil)
		r.Host,r.TLS=edgeHost,&tls.ConnectionState{}
		r.Header.Set("Cf-Access-Jwt-Assertion",tc.token)
		r.Header.Set("Origin",tc.origin)
		r.Header.Set("Content-Type","application/x-www-form-urlencoded")
		w:=httptest.NewRecorder()
		g.ServeHTTP(w,r)
		if w.Code!=tc.want{t.Errorf("%s %s: %d want %d",tc.method,tc.path,w.Code,tc.want)}
	}
	if calls!=2{t.Fatalf("proxied %d requests",calls)}
}

func TestLeaseHistoryReadOnlyRoute(t *testing.T) {
	for _,c:=range []struct{method,path string;want bool}{
		{"GET","/?view=lease-history",true},
		{"GET","/?view=lease-history&actor=admin",true},
		{"GET","/?view=lease-history&actor=automatic",true},
		{"GET","/?view=lease-history&page=2",true},
		{"GET","/?view=lease-history&actor=automatic&page=2",true},
		{"GET","/?view=lease-history&page=10000",true},
		{"GET","/?view=lease-history&page=0",false},
		{"GET","/?view=lease-history&page=01",false},
		{"GET","/?view=lease-history&page=10001",false},
		{"GET","/?view=lease-history&page=2&page=3",false},
		{"GET","/?view=lease-history&page=2&actor=admin",false},
		{"POST","/?view=lease-history&page=2",false},
		{"POST","/?view=lease-history",false},
		{"GET","/?view=lease-history&actor=admin&actor=automatic",false},
		{"GET","/?view=lease-history&actor=unknown",false},
		{"GET","/?view=lease-history&other=x",false},
	} {
		if got:=allowedRoute(httptest.NewRequest(c.method,c.path,nil), false);got!=c.want {t.Errorf("%s %s: %v",c.method,c.path,got)}
	}
}


func TestReleaseHistoryPaginationReadOnly(t *testing.T) {
	for _,c:=range []struct{method,path string;want bool}{
		{"GET","/?view=client-releases",true},
		{"POST","/?view=client-releases",true},
		{"GET","/?view=client-releases&history=internal&page=2",true},
		{"GET","/?view=client-releases&history=stable&page=10000",true},
		{"POST","/?view=client-releases&history=stable&page=2",false},
		{"GET","/?view=client-releases&history=unknown&page=2",false},
		{"GET","/?view=client-releases&history=stable&page=0",false},
		{"GET","/?view=client-releases&history=stable&page=01",false},
		{"GET","/?view=client-releases&history=stable&page=10001",false},
		{"GET","/?view=client-releases&history=stable&page=2&page=3",false},
	}{
		if got:=allowedRoute(httptest.NewRequest(c.method,c.path,nil), false);got!=c.want{t.Errorf("%s %s: %v",c.method,c.path,got)}
	}
}
