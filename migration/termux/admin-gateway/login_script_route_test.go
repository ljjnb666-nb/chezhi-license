package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginScriptGatewayRoute(t *testing.T) {
	const host = "admin.fixture.invalid"
	const path = "/login-ui.js"
	const validAssertion = "fixture-access"
	const script = "void 0;"
	for _, mode := range []string{"access", "private"} {
		t.Run(mode, func(t *testing.T) {
			g := &gate{host: host, budget: make(chan struct{}, 1), proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != path || r.Method != http.MethodGet {
					t.Errorf("unexpected proxy request: %s %s", r.Method, r.URL.RequestURI())
				}
				w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
				_, _ = w.Write([]byte(script))
			})}
			assertion := validAssertion
			if mode == "private" {
				assertion = ""
				g.privateVerify = func(r *http.Request) bool { return r.TLS.HandshakeComplete }
			} else {
				g.verify = func(_ context.Context, token string) bool { return token == validAssertion }
			}
			check := func(method, target, hostname, token string, verified bool, status int) {
				t.Helper()
				r := httptest.NewRequest(method, target, nil)
				r.Host, r.TLS = hostname, &tls.ConnectionState{HandshakeComplete: verified}
				if token != "" {
					r.Header.Set("Cf-Access-Jwt-Assertion", token)
				}
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r)
				if w.Code != status || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
					t.Fatalf("%s %s: got %d, want %d", method, target, w.Code, status)
				}
				if status == http.StatusOK && (w.Body.String() != script || w.Header().Get("Content-Type") != "application/javascript; charset=utf-8") {
					t.Fatal("gateway did not pass through JavaScript")
				}
			}

			if cloudAdminGateway {
				check(http.MethodGet, path, host, assertion, true, http.StatusOK)
				check(http.MethodGet, path, host, "", false, http.StatusForbidden)
				check(http.MethodGet, path, host, "invalid-or-mixed-assertion", true, http.StatusForbidden)
			} else {
				check(http.MethodGet, path, host, assertion, true, http.StatusNotFound)
			}
			for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut, http.MethodDelete} {
				check(method, path, host, assertion, true, http.StatusNotFound)
			}
			for _, target := range []string{path + "?x=1", path + "?", path + "/", "/%6cogin-ui.js", "https://" + host + path} {
				check(http.MethodGet, target, host, assertion, true, http.StatusNotFound)
			}
			check(http.MethodGet, path, "foreign.fixture.invalid", assertion, true, http.StatusNotFound)
			g.host = "" // The original phone hostname is excluded even in a cloud build.
			check(http.MethodGet, path, edgeHost, assertion, true, http.StatusNotFound)
		})
	}
}
