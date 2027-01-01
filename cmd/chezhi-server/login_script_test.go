package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	webassets "chezhi.local/licenseprototype/web"
)

func TestLoginScriptAndPagePolicy(t *testing.T) {
	const path = "/login-ui.js"
	const host = "localhost:18443"
	const origin = "http://" + host
	const baseCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	g := newAdminGateway(Web{testStore(t), "fixture-password", "fixture-csrf", host})
	call := func(method, target string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Host = host
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	check := func(w *httptest.ResponseRecorder, status int, csp string) {
		t.Helper()
		if got := w.Header().Get("Content-Security-Policy"); w.Code != status || got != csp {
			t.Fatalf("status %d, CSP %q; want %d, %q", w.Code, got, status, csp)
		}
	}

	loginCSP := baseCSP
	js := call(http.MethodGet, path, nil, nil)
	switch {
	case !webassets.CloudAdminUI:
		check(js, http.StatusUnauthorized, baseCSP)
	case webassets.LoginJS == "":
		check(js, http.StatusNotFound, baseCSP)
	default:
		loginCSP += "; script-src 'self'"
		check(js, http.StatusOK, baseCSP)
		if js.Body.String() != webassets.LoginJS || js.Header().Get("Content-Type") != "application/javascript; charset=utf-8" ||
			js.Header().Get("Cache-Control") != "no-store" || js.Header().Get("X-Content-Type-Options") != "nosniff" ||
			len(js.Result().Cookies()) != 0 {
			t.Fatal("unexpected login script response")
		}
	}
	if webassets.CloudAdminUI {
		for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut} {
			w := call(method, path, nil, nil)
			check(w, http.StatusMethodNotAllowed, baseCSP)
			if w.Header().Get("Allow") != http.MethodGet {
				t.Errorf("missing Allow on %s", method)
			}
		}
		for _, alias := range []string{path + "?x=1", path + "?", "/%6cogin-ui.js", origin + path} {
			check(call(http.MethodGet, alias, nil, nil), http.StatusNotFound, baseCSP)
		}
	}

	check(call(http.MethodGet, "/login", nil, nil), http.StatusOK, loginCSP)
	form := url.Values{"username": {"admin"}, "password": {"fixture-password"}, "login_csrf": {"invalid"}}
	check(call(http.MethodPost, "/login", form, nil), http.StatusForbidden, baseCSP)
	form.Set("login_csrf", g.loginToken())
	form.Set("password", "incorrect-fixture")
	failed := call(http.MethodPost, "/login", form, nil)
	check(failed, http.StatusUnauthorized, loginCSP)
	if len(failed.Result().Cookies()) != 0 {
		t.Fatal("failed login issued a cookie")
	}
	form.Set("password", "fixture-password")
	ok := call(http.MethodPost, "/login", form, nil)
	check(ok, http.StatusSeeOther, baseCSP)
	cookies := ok.Result().Cookies()
	if ok.Header().Get("Location") != "/" || len(cookies) != 1 ||
		cookies[0].Name != "chezhi_admin" || cookies[0].Path != "/" || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("successful login redirect or local session cookie changed")
	}
	check(call(http.MethodGet, "/login", nil, cookies[0]), http.StatusSeeOther, baseCSP)
	if !webassets.CloudAdminUI {
		check(call(http.MethodGet, path, nil, cookies[0]), http.StatusNotFound, baseCSP)
	}
}
