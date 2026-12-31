package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestExactOrderReferenceRoute(t *testing.T) {
	for _, test := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/?view=cards&order_ref=" + url.QueryEscape("工单#1"), true},
		{"POST", "/?view=cards&order_ref=" + url.QueryEscape("工单#1"), true},
		{"GET", "/?view=cards&order_ref=a&order_ref=b", false},
		{"GET", "/?view=cards&order_ref=", false},
		{"GET", "/?view=cards&order_ref=%00", false},
		{"GET", "/?view=cards&order_ref=" + url.QueryEscape(strings.Repeat("汉", 27)), false},
		{"GET", "/?view=orders&order_ref=a", false},
		{"GET", "/activate", false},
		{"GET", "/purchase", false},
	} {
		if got := allowedRoute(httptest.NewRequest(test.method, test.path, nil), false); got != test.want {
			t.Errorf("%s %s: got %t, want %t", test.method, test.path, got, test.want)
		}
	}
}
