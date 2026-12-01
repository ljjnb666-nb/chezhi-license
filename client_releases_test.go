package main

import (
	"net/http/httptest"
	"testing"
)

func TestClientReleaseViewOwnerAndMethod(t *testing.T) {
	for _, tc := range []struct {
		role, method, query string
		login               bool
		want                int
	}{
		{"owner", "GET", "view=client-releases", false, 403},
		{"viewer", "GET", "view=client-releases", true, 403},
		{"owner", "POST", "view=client-releases", true, 405},
		{"owner", "GET", "view=client-releases&q=ignored", true, 404},
		{"owner", "GET", "view=client-releases", true, 200},
	} {
		response := httptest.NewRecorder()
		Web{}.serveClientReleases(response, httptest.NewRequest(tc.method, "/?"+tc.query, nil), Principal{Role: tc.role}, tc.login)
		if response.Code != tc.want {
			t.Fatalf("%+v status %d", tc, response.Code)
		}
		if tc.want == 200 && response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable release page")
		}
	}
}
