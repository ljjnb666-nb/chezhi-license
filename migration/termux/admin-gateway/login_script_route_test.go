package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginAssetGatewayRoutes(t *testing.T) {
	for _, asset := range []struct{ path, content, mimeType string }{
		{"/login-ui.js", "void 0;", "application/javascript; charset=utf-8"},
		{"/login-brand.webp", "fixture WebP response bytes", "image/webp"},
	} {
		t.Run(asset.path[1:], func(t *testing.T) {
			checkLoginAssetGatewayRoute(t, asset.path, asset.content, asset.mimeType)
		})
	}
}

func checkLoginAssetGatewayRoute(t *testing.T, path, content, mimeType string) {
	const host = "admin.fixture.invalid"
	const validAssertion = "fixture-access"
	for _, mode := range []string{"access", "private"} {
		t.Run(mode, func(t *testing.T) {
			g := &gate{host: host, budget: make(chan struct{}, 1), proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != path || r.Method != http.MethodGet {
					t.Errorf("unexpected proxy request: %s %s", r.Method, r.URL.RequestURI())
				}
				w.Header().Set("Content-Type", mimeType)
				_, _ = w.Write([]byte(content))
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
				if w.Code != status || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") ||
					w.Header().Get("X-Content-Type-Options") != "nosniff" {
					t.Fatalf("%s %s: got %d, want %d", method, target, w.Code, status)
				}
				if status == http.StatusOK && (w.Body.String() != content || w.Header().Get("Content-Type") != mimeType) {
					t.Fatal("gateway did not preserve login asset body and content type")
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
			for _, target := range []string{path + "?x=1", path + "?", path + "/", "/%6c" + path[2:], "https://" + host + path} {
				check(http.MethodGet, target, host, assertion, true, http.StatusNotFound)
			}
			check(http.MethodGet, path, "foreign.fixture.invalid", assertion, true, http.StatusNotFound)
			g.host = "" // The original phone hostname is excluded even in a cloud build.
			check(http.MethodGet, path, edgeHost, assertion, true, http.StatusNotFound)
		})
	}
}
