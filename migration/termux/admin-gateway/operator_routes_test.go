package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperatorRoutesAcrossGatewayModes(t *testing.T) {
	cardID := strings.Repeat("a", 24)
	inspector := "/?view=cards&card_id=" + cardID
	filter := "/?view=audit&aa=admin&ax=bind&ac=" + cardID + "&ar=Order%231&af=2027-01-01&at=2027-01-02&ap=2"
	for _, private := range []bool{false, true} {
		g := &gate{host: "fixture.invalid", budget: make(chan struct{}, 1),
			proxy: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})}
		if private {
			g.privateVerify = func(r *http.Request) bool { return r.Header.Get("fixture-private") == "yes" }
		} else {
			g.verify = func(_ context.Context, token string) bool { return token == "fixture" }
		}
		call := func(method, path string, auth bool) int {
			r := httptest.NewRequest(method, path, nil)
			r.Host, r.TLS = g.host, &tls.ConnectionState{}
			if private && auth {
				r.Header.Set("fixture-private", "yes")
			} else if auth {
				r.Header.Set("Cf-Access-Jwt-Assertion", "fixture")
			}
			out := httptest.NewRecorder()
			g.ServeHTTP(out, r)
			return out.Code
		}
		for _, path := range []string{inspector, filter, "/?view=audit&ap=1", "/?ap=2", "/?view=cards&q=AAAAA", "/?view=audit&aa=&ax=&ac=&ar=&af=&at="} {
			if got := call("GET", path, true); got != 200 {
				t.Errorf("private=%t valid path %s returned %d", private, path, got)
			}
			if got := call("GET", path, false); got != 403 {
				t.Errorf("private=%t missing identity %s returned %d", private, path, got)
			}
			if got := call("POST", path, true); got != 404 {
				t.Errorf("private=%t POST %s returned %d", private, path, got)
			}
		}
		for _, path := range []string{
			inspector + "&card_id=" + cardID, inspector + "&view=cards", inspector + "&order_ref=x",
			"/?view=cards&card_id=" + strings.ToUpper(cardID), "/?view=orders&card_id=" + cardID,
			"/?view=audit&ar=" + strings.Repeat("a", 81), "/?view=audit&ar=%FF", "/?view=audit&ax=reveal",
			"/?view=audit&af=2027-02-29", "/?view=audit&af=2027-01-02&at=2027-01-01",
			"/?view=audit&aa=admin&ap=0", "/?view=audit&aa=admin&ap=01", "/?view=audit&aa=admin&ap=2147483648",
			filter + "&aa=other", filter + "&url=https://outside.invalid", "/?view=cards&ax=issue",
		} {
			if got := call("GET", path, true); got != 404 {
				t.Errorf("private=%t invalid path %s returned %d", private, path, got)
			}
		}
	}
}
