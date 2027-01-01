package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	webassets "chezhi.local/licenseprototype/web"
)

func TestLoginAssetsAndPagePolicy(t *testing.T) {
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
	check := func(t *testing.T, w *httptest.ResponseRecorder, status int, csp string) {
		t.Helper()
		if got := w.Header().Get("Content-Security-Policy"); w.Code != status || got != csp {
			t.Fatalf("status %d, CSP %q; want %d, %q", w.Code, got, status, csp)
		}
	}

	loginCSP := baseCSP
	assets := []struct{ path, content, mimeType, directive string }{
		{"/login-ui.js", webassets.LoginJS, "application/javascript; charset=utf-8", "script-src 'self'"},
		{"/login-brand.webp", webassets.LoginBrandWebP, "image/webp", "img-src 'self'"},
	}
	for _, asset := range assets {
		if webassets.CloudAdminUI && asset.content != "" {
			loginCSP += "; " + asset.directive
		}
		t.Run(asset.path[1:], func(t *testing.T) {
			w := call(http.MethodGet, asset.path, nil, nil)
			switch {
			case !webassets.CloudAdminUI:
				check(t, w, http.StatusUnauthorized, baseCSP)
				return
			case asset.content == "":
				check(t, w, http.StatusNotFound, baseCSP)
			default:
				check(t, w, http.StatusOK, baseCSP)
				if w.Body.String() != asset.content || w.Header().Get("Content-Type") != asset.mimeType ||
					w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
					len(w.Result().Cookies()) != 0 {
					t.Fatal("unexpected login asset response")
				}
				if asset.mimeType == "image/webp" && http.DetectContentType(w.Body.Bytes()) != asset.mimeType {
					t.Fatal("embedded login brand is not a WebP")
				}
			}
			for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut, http.MethodOptions} {
				w := call(method, asset.path, nil, nil)
				check(t, w, http.StatusMethodNotAllowed, baseCSP)
				if w.Header().Get("Allow") != http.MethodGet {
					t.Errorf("missing Allow on %s", method)
				}
			}
			for _, alias := range []string{asset.path + "?x=1", asset.path + "?", "/%6c" + asset.path[2:], origin + asset.path} {
				check(t, call(http.MethodGet, alias, nil, nil), http.StatusNotFound, baseCSP)
			}
		})
	}

	page := call(http.MethodGet, "/login", nil, nil)
	check(t, page, http.StatusOK, loginCSP)
	form := url.Values{"username": {"admin"}, "password": {"fixture-password"}, "login_csrf": {"invalid"}}
	check(t, call(http.MethodPost, "/login", form, nil), http.StatusForbidden, baseCSP)
	form.Set("login_csrf", g.loginToken())
	form.Set("password", "incorrect-fixture")
	failed := call(http.MethodPost, "/login", form, nil)
	check(t, failed, http.StatusUnauthorized, loginCSP)
	if webassets.LoginBrandWebP != "" {
		for _, w := range []*httptest.ResponseRecorder{page, failed} {
			if !strings.Contains(w.Body.String(), `src="/login-brand.webp"`) || !strings.Contains(w.Body.String(), `src="/login-ui.js"`) {
				t.Fatalf("login template on status %d lost the image or animation script", w.Code)
			}
		}
	}
	if len(failed.Result().Cookies()) != 0 {
		t.Fatal("failed login issued a cookie")
	}
	form.Set("password", "fixture-password")
	ok := call(http.MethodPost, "/login", form, nil)
	check(t, ok, http.StatusSeeOther, baseCSP)
	cookies := ok.Result().Cookies()
	if ok.Header().Get("Location") != "/" || len(cookies) != 1 ||
		cookies[0].Name != "chezhi_admin" || cookies[0].Path != "/" || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("successful login redirect or local session cookie changed")
	}
	check(t, call(http.MethodGet, "/login", nil, cookies[0]), http.StatusSeeOther, baseCSP)
	if !webassets.CloudAdminUI {
		for _, asset := range assets {
			check(t, call(http.MethodGet, asset.path, nil, cookies[0]), http.StatusNotFound, baseCSP)
		}
	}
}
