package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOrderNavigationAcrossGatewayModes(t *testing.T) {
	const exact = "/?view=orders&order_exact=ref%26x"
	const cards = "/?view=cards&order_ref=ref%26x&oq=ref&oc=test&op=2"
	tests := []struct {
		method, path string
		status       int
	}{
		{"GET", exact, 200},
		{"GET", cards, 200},
		{"GET", cards + "&page=2&status=x&channel=test", 200},
		{"POST", cards, 200},
		{"POST", exact, 404},
		{"POST", cards + "&page=2", 404},
		{"GET", exact + "&order_exact=other", 404},
		{"GET", exact + "&oq=x", 404},
		{"GET", "/?view=orders&order_exact=%00", 404},
		{"GET", "/?view=orders&order_exact=" + strings.Repeat("a", 81), 404},
		{"GET", "/?view=orders&order_exact=%FF", 404},
		{"GET", cards + "&op=3", 404},
		{"GET", cards + "&order_ref=more", 404},
		{"GET", cards + "&return=https://outside.invalid", 404},
		{"GET", "/?view=cards&order_ref=ref&op=+1", 404},
		{"GET", "/?view=cards&order_ref=ref&op=2147483648", 404},
		{"GET", "/?view=cards&order_ref=ref&oq=" + strings.Repeat("a", 81), 404},
		{"GET", "/?view=cards&order_ref=ref&oc=bogus", 404},
		{"GET", "/?view=cards&op=2", 404},
		{"GET", "/?order_ref=ref&op=2", 404},
	}
	for _, private := range []bool{false, true} {
		g := &gate{host: "admin.fixture.invalid", budget: make(chan struct{}, 1),
			proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})}
		if private {
			g.privateVerify = func(r *http.Request) bool { return r.Header.Get("Fixture-Private") == "yes" }
		} else {
			g.verify = func(_ context.Context, token string) bool { return token == "fixture" }
		}
		call := func(method, path string, authorize bool, origin string) int {
			r := httptest.NewRequest(method, path, nil)
			r.Host, r.TLS = g.host, &tls.ConnectionState{}
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if authorize && private {
				r.Header.Set("Fixture-Private", "yes")
			} else if authorize {
				r.Header.Set("Cf-Access-Jwt-Assertion", "fixture")
			}
			out := httptest.NewRecorder()
			g.ServeHTTP(out, r)
			return out.Code
		}
		for _, tc := range tests {
			if got := call(tc.method, tc.path, true, "https://"+g.host); got != tc.status {
				t.Errorf("private=%t %s %s: got %d, want %d", private, tc.method, tc.path, got, tc.status)
			}
		}
		if got := call("GET", exact, false, ""); got != 403 {
			t.Errorf("private=%t missing identity: %d", private, got)
		}
		if got := call("POST", cards, true, "https://outside.invalid"); got != 403 {
			t.Errorf("private=%t cross-origin POST: %d", private, got)
		}
	}
}
