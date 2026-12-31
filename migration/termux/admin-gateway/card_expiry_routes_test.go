package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCardExpiryRoutePrivateReadOnly(t *testing.T) {
	const valid = "/?view=cards&expiring_within=7d"
	for _, test := range []struct {
		private      bool
		method, path string
		want         int
	}{
		{true, http.MethodGet, valid, http.StatusOK},
		{true, http.MethodGet, "/?ap=1&channel=wechat&expiring_within=7d&order_ref=fixture&page=2&q=test&status=&view=cards", http.StatusOK},
		{false, http.MethodGet, valid, http.StatusNotFound},
		{true, http.MethodPost, valid, http.StatusNotFound},
		{true, http.MethodHead, valid, http.StatusNotFound},
		{true, http.MethodGet, "/?expiring_within=7d", http.StatusNotFound},
		{true, http.MethodGet, "/?view=overview&expiring_within=7d", http.StatusNotFound},
		{true, http.MethodGet, "/backup?expiring_within=7d", http.StatusNotFound},
		{true, http.MethodGet, "/?view=cards&expiring_within=", http.StatusNotFound},
		{true, http.MethodGet, "/?view=cards&expiring_within=8d", http.StatusNotFound},
		{true, http.MethodGet, "/?view=cards&expiring_within=%zz", http.StatusNotFound},
		{true, http.MethodGet, valid + "&expiring_within=7d", http.StatusNotFound},
		{true, http.MethodGet, valid + "&view=cards", http.StatusNotFound},
		{true, http.MethodGet, valid + "&extra=1", http.StatusNotFound},
	} {
		g := &gate{host: "admin.fixture.invalid", budget: make(chan struct{}, 1),
			proxy: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})}
		if test.private {
			g.privateVerify = func(*http.Request) bool { return true }
		}
		r := httptest.NewRequest(test.method, test.path, nil)
		r.Host, r.TLS = g.host, &tls.ConnectionState{}
		out := httptest.NewRecorder()
		g.ServeHTTP(out, r)
		if out.Code != test.want {
			t.Errorf("private=%t %s %s: got %d, want %d", test.private, test.method, test.path, out.Code, test.want)
		}
	}
}
