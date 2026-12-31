package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestAccessJWTAndManagementBoundary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuer, audience, email := "https://fixture.invalid", "management-fixture", "operator@example.invalid"
	claims := jwt.Claims{Issuer: issuer, Audience: jwt.Audience{audience}, Subject: "fake-user",
		Expiry: jwt.NewNumericDate(now.Add(time.Hour)), IssuedAt: jwt.NewNumericDate(now)}
	check := verifyAccessClaims(issuer, audience, email, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}})
	sign := func(key *rsa.PrivateKey, claims jwt.Claims, email string) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(claims).Claims(map[string]any{"email": email}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	valid := sign(key, claims, email)
	if !check(context.Background(), valid) {
		t.Fatal("valid signed token denied")
	}
	wrongAud := claims
	wrongAud.Audience = jwt.Audience{"other"}
	wrongIss := claims
	wrongIss.Issuer = "https://foreign.invalid"
	expired := claims
	expired.Expiry = jwt.NewNumericDate(now.Add(-time.Second))
	future := claims
	future.NotBefore = jwt.NewNumericDate(now.Add(time.Minute))
	for name, raw := range map[string]string{
		"foreign signature": sign(foreign, claims, email),
		"wrong issuer":      sign(key, wrongIss, email), "wrong audience": sign(key, wrongAud, email),
		"expired": sign(key, expired, email), "not yet valid": sign(key, future, email),
		"wrong email": sign(key, claims, "other@example.invalid"),
		"missing":     "",
	} {
		t.Run(name, func(t *testing.T) {
			if check(context.Background(), raw) {
				t.Fatal("invalid assertion accepted")
			}
		})
	}

	allowed := &gate{verify: check, budget: make(chan struct{}, 1), proxy: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })}
	for _, tt := range []struct {
		name, method, path, origin, assertion, site string
		code                                        int
	}{
		{"login", "GET", "/login", "", valid, "", 200},
		{"query", "GET", "/?view=cards&q=fixture", "", valid, "", 200},
		{"admin JS", "GET", "/admin-ui.js", "", valid, "", 200},
		{"issue", "POST", "/?view=issue", "https://" + edgeHost, valid, "same-origin", 200},
		{"missing assertion", "GET", "/", "", "", "", 403},
		{"foreign origin", "POST", "/login", "https://other.invalid", valid, "", 403},
		{"cross site", "POST", "/login", "https://" + edgeHost, valid, "cross-site", 403},
		{"duplicate query", "GET", "/?view=cards&view=issue", "", valid, "", 404},
		{"preview activation", "GET", "/admin-preview/activate", "", valid, "", 200},
		{"preview purchase", "GET", "/admin-preview/purchase", "", valid, "", 200},
		{"preview missing access", "GET", "/admin-preview/purchase", "", "", "", 403},
		{"preview POST denied", "POST", "/admin-preview/activate", "https://" + edgeHost, valid, "same-origin", 404},
		{"preview query denied", "GET", "/admin-preview/purchase?x=1", "", valid, "", 404},
		{"legacy activation denied", "GET", "/activate", "", valid, "", 404},
		{"legacy purchase denied", "GET", "/purchase", "", valid, "", 404},
		{"diagnostics", "GET", "/readyz", "", valid, "", 404},
		{"backup export", "GET", "/backup", "", valid, "", 404},
		{"license API", "POST", "/api/v2/licenses/activate", "https://" + edgeHost, valid, "", 404},
		{"alias", "GET", "/%6cogin", "", valid, "", 404},
		{"unknown method", "PUT", "/login", "", valid, "", 404},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body *strings.Reader
			if tt.method == "POST" {
				body = strings.NewReader("fixture=1")
			} else {
				body = strings.NewReader("")
			}
			r := httptest.NewRequest(tt.method, "https://"+edgeHost+tt.path, body)
			r.URL.Scheme, r.URL.Host = "", ""
			if tt.method == "POST" {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if tt.assertion != "" {
				r.Header.Set("Cf-Access-Jwt-Assertion", tt.assertion)
			}
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.site != "" {
				r.Header.Set("Sec-Fetch-Site", tt.site)
			}
			r.Header.Set("Cf-Access-Authenticated-User-Email", email)
			w := httptest.NewRecorder()
			allowed.ServeHTTP(w, r)
			if w.Code != tt.code || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("status %d, want %d; cache %q", w.Code, tt.code, w.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestTranslatedBrowserRequestKeepsOnlyAppSession(t *testing.T) {
	proxy := sourceProxy(x509.NewCertPool(), false)
	in := httptest.NewRequest("POST", "https://"+edgeHost+"/?view=issue", strings.NewReader("csrf=fixture"))
	in.Header.Set("Cf-Access-Jwt-Assertion", "must not reach backend")
	in.Header.Set("X-Forwarded-For", "untrusted")
	in.Header.Set("Authorization", "untrusted")
	in.Header.Set("X-Chezhi-Admin-Capability", "untrusted")
	in.Header.Set("Origin", "https://"+edgeHost)
	in.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	in.Header.Set("Cookie", "CF_Authorization=discard; "+sessionName+"="+strings.Repeat("a", 64))
	out := in.Clone(in.Context())
	proxy.Rewrite(&httputil.ProxyRequest{In: in, Out: out})
	if out.Host != sourceHost || out.URL.Host != sourceHost || out.Header.Get("Origin") != "https://"+sourceHost ||
		out.URL.RawQuery != "view=issue" || out.Header.Get("Authorization") != "" ||
		out.Header.Get("X-Chezhi-Admin-Capability") != "" ||
		out.Header.Get("Cf-Access-Jwt-Assertion") != "" || out.Header.Get("X-Forwarded-For") != "" ||
		len(out.Cookies()) != 1 || out.Cookies()[0].Name != sessionName {
		t.Fatal("unexpected upstream request")
	}
	privateOut := in.Clone(in.Context())
	sourceProxy(x509.NewCertPool(), true).Rewrite(&httputil.ProxyRequest{In: in, Out: privateOut})
	if values := privateOut.Header.Values("X-Chezhi-Admin-Capability"); len(values) != 1 || values[0] != "card-expiry-filter" {
		t.Fatal("private gateway did not replace the browser header with its capability")
	}
	res := &http.Response{Header: make(http.Header)}
	res.Header.Set("Location", "/login")
	res.Header.Add("Set-Cookie", sessionName+"=; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=0")
	res.Header.Add("Set-Cookie", "other=discard; Secure; Path=/")
	if err := proxy.ModifyResponse(res); err != nil || len(res.Cookies()) != 1 || res.Cookies()[0].MaxAge != -1 {
		t.Fatal("unexpected session clearing response")
	}
	res.Header.Set("Location", "//foreign.invalid/")
	if proxy.ModifyResponse(res) == nil {
		t.Fatal("external redirect accepted")
	}
}

func TestReleaseDraftConfirmationRedirectStaysOnItsExactRoute(t *testing.T) {
	proxy := sourceProxy(x509.NewCertPool(), false)
	const workspace = "/?view=client-releases"
	tests := []struct {
		name, method, path, location string
		status                       int
		allowed                      bool
	}{
		{"committed draft", http.MethodPost, workspace, workspace, http.StatusSeeOther, true},
		{"other request", http.MethodPost, "/?view=cards", workspace, http.StatusSeeOther, false},
		{"unexpected query", http.MethodPost, workspace + "&extra=1", workspace, http.StatusSeeOther, false},
		{"GET response", http.MethodGet, workspace, workspace, http.StatusSeeOther, false},
		{"wrong redirect code", http.MethodPost, workspace, workspace, http.StatusTemporaryRedirect, false},
		{"extra destination query", http.MethodPost, workspace, workspace + "&extra=1", http.StatusSeeOther, false},
		{"external destination", http.MethodPost, workspace, "//outside.invalid/" + workspace, http.StatusSeeOther, false},
		{"missing request", "", "", workspace, http.StatusSeeOther, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := &http.Response{Header: make(http.Header), StatusCode: test.status}
			r.Header.Set("Location", test.location)
			if test.method != "" {
				r.Request = httptest.NewRequest(test.method, "https://"+sourceHost+test.path, nil)
			}
			if err := proxy.ModifyResponse(r); (err == nil) != test.allowed {
				t.Fatalf("redirect allowed = %t, want %t (error %v)", err == nil, test.allowed, err)
			}
		})
	}
}
