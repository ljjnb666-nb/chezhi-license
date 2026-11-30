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
