package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCardExpiryFilter(t *testing.T) {
	checkCardExpiryFilter(t, testStore(t))
}

func TestPostgresCardExpiryFilter(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	checkCardExpiryFilter(t, s)
}

func checkCardExpiryFilter(t *testing.T, s *Store) {
	t.Helper()
	now := time.Date(2026, 12, 31, 15, 20, 0, 123456789, time.UTC)
	clock := now.Add(-8 * 24 * time.Hour)
	s.now = func() time.Time { return clock }
	keys, err := s.issue(7, 26, 100, "wechat", "expiry-fixture")
	if err != nil {
		t.Fatal(err)
	}
	activate := func(key string, at time.Time) string {
		t.Helper()
		clock = at
		if result, err := s.validate(key, "expiry-fixture-device"); err != nil || !result.Valid {
			t.Fatal("activate fixture", err)
		}
		return key[:5]
	}
	var expected []string
	expected = append(expected, activate(keys[0], now.Add(-7*24*time.Hour+time.Nanosecond)))
	for _, key := range keys[1:21] {
		expected = append(expected, activate(key, now))
	}
	activate(keys[21], now.Add(-7*24*time.Hour-time.Nanosecond))
	activate(keys[22], now.Add(-7*24*time.Hour))
	activate(keys[23], now.Add(time.Nanosecond))
	activate(keys[24], now)
	permanent, err := s.issue(0, 1, 100, "alipay", "permanent-fixture")
	if err != nil {
		t.Fatal(err)
	}
	activate(permanent[0], now)
	state, _, err := s.readView(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.change(state.Cards[24].ID, "revoke"); err != nil {
		t.Fatal(err)
	}
	if err := s.change(state.Cards[0].ID, "unbind"); err != nil {
		t.Fatal(err)
	}
	clock = now
	w := Web{s, "secret", "csrf", "127.0.0.1:12345"}
	call := func(method, path, role string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+w.host+path, nil)
		ctx := r.Context()
		if role != "" {
			ctx = context.WithValue(ctx, principalKey{}, Principal{Role: role})
		}
		if s.pg != nil {
			ctx = context.WithValue(ctx, serverRequestKey{}, serverRequest{})
		}
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r.WithContext(ctx))
		return out
	}
	const expiry = "/?view=cards&expiring_within=7d"
	const filter = expiry + "&q=EXPIRY&channel=wechat&order_ref=expiry-fixture"
	unfiltered := call(http.MethodGet, expiry, "owner")
	if unfiltered.Code != 200 || !strings.Contains(unfiltered.Body.String(), "匹配 21 张卡密") {
		t.Fatalf("expiry-only query: %d or incorrect count", unfiltered.Code)
	}
	for _, role := range []string{"owner", "operator", "viewer"} {
		first := call(http.MethodGet, filter, role)
		if first.Code != 200 || !strings.Contains(first.Body.String(), "匹配 21 张卡密") {
			t.Fatalf("role %s: list response %d or incorrect count", role, first.Code)
		}
	}
	if got := call(http.MethodGet, filter, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("anonymous request: %d", got)
	}
	checkPage := func(extra string, wantPage int, want []string) {
		t.Helper()
		u, err := url.Parse(filter + extra)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		var d Dashboard
		if s.pg == nil {
			d = buildDashboard(s.snapshot(), now, q)
		} else {
			v := View{Section: "cards", Now: now}
			if err := s.pg.dashboardPage(context.Background(), &v, q); err != nil {
				t.Fatal(err)
			}
			d = v.Dashboard
		}
		if d.Count != 21 || d.Stats.Total != 27 || d.Pages != 2 || d.Page != wantPage || len(d.Cards) != len(want) {
			t.Fatalf("page %d: count=%d total=%d page=%d/%d rows=%d", wantPage, d.Count, d.Stats.Total, d.Page, d.Pages, len(d.Cards))
		}
		for i, card := range d.Cards {
			if card.Prefix != want[len(want)-1-i] {
				t.Fatalf("page %d: unexpected row at index %d", wantPage, i)
			}
		}
		link, other := d.Next, d.Prev
		if wantPage == 2 {
			link, other = d.Prev, d.Next
		}
		if other != "" {
			t.Fatal("unexpected link from list boundary")
		}
		pager, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		q.Set("page", strconv.Itoa(3-wantPage))
		q.Set("status", "")
		q.Set("ap", strconv.Itoa(d.AuditPage))
		if pager.Query().Encode() != q.Encode() {
			t.Fatalf("pagination lost filters: %s", link)
		}
	}
	checkPage("", 1, expected[1:])
	checkPage("&page=99", 2, expected[:1])
	page := call(http.MethodGet, filter+"&status="+url.QueryEscape("已解绑"), "viewer")
	if page.Code != 200 || !strings.Contains(page.Body.String(), "匹配 1 张卡密") {
		t.Fatalf("status intersection: %d", page.Code)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/?view=cards&expiring_within="},
		{http.MethodGet, "/?view=cards&expiring_within=8d"},
		{http.MethodGet, "/?view=cards&expiring_within=%zz"},
		{http.MethodGet, "/?view=cards&expiring_within=7d&expiring_within=7d"},
		{http.MethodGet, "/?view=cards&view=cards&expiring_within=7d"},
		{http.MethodGet, "/?view=overview&expiring_within=7d"},
		{http.MethodPost, filter},
	} {
		if got := call(tc.method, tc.path, "owner").Code; got != http.StatusBadRequest {
			t.Errorf("%s %s: %d", tc.method, tc.path, got)
		}
	}
}
