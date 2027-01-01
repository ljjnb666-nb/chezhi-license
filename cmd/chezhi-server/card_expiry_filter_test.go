package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	if s.pg != nil {
		state, _, err = s.readView(context.Background(), true)
		if err != nil {
			t.Fatal(err)
		}
	}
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
	readPage := func(q url.Values) Dashboard {
		t.Helper()
		if s.pg == nil {
			return buildDashboard(s.snapshot(), now, testAdminReadQuery(t, q))
		}
		query := testAdminReadQuery(t, q)
		v := View{Section: "cards", Now: now}
		if err := s.pg.dashboardPage(context.Background(), &v, query); err != nil {
			t.Fatal(err)
		}
		want := buildDashboard(state, now, query)
		got := v.Dashboard
		if got.Count != want.Count || got.Page != want.Page || got.Pages != want.Pages ||
			got.Prev != want.Prev || got.Next != want.Next || len(got.Cards) != len(want.Cards) {
			t.Fatalf("Go/PG paging mismatch for %s: count %d/%d, page %d/%d", q.Encode(), got.Count, want.Count, got.Page, want.Page)
		}
		for i, card := range got.Cards {
			if card.ID != want.Cards[i].ID || card.ExpiringSoon != want.Cards[i].ExpiringSoon {
				t.Fatalf("Go/PG row or badge mismatch for %s at position %d", q.Encode(), i)
			}
		}
		return got
	}
	checkPage := func(extra string, wantPage int, want []string) {
		t.Helper()
		u, err := url.Parse(filter + extra)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		d := readPage(q)
		if d.Count != 21 || d.Stats.Total != 27 || d.Pages != 2 || d.Page != wantPage || len(d.Cards) != len(want) {
			t.Fatalf("page %d: count=%d total=%d page=%d/%d rows=%d", wantPage, d.Count, d.Stats.Total, d.Page, d.Pages, len(d.Cards))
		}
		for i, card := range d.Cards {
			if card.Prefix != want[len(want)-1-i] || !card.ExpiringSoon {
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
		if pager.Query().Encode() != q.Encode() {
			t.Fatalf("pagination lost filters: %s", link)
		}
	}
	checkPage("", 1, expected[1:])
	checkPage("&page=99", 2, expected[:1])
	expiringIDs := make(map[string]bool, 21)
	for _, card := range state.Cards[:21] {
		expiringIDs[card.ID] = true
	}
	for _, p := range []string{"1", "2"} {
		for _, card := range readPage(url.Values{"view": {"cards"}, "page": {p}}).Cards {
			if card.ExpiringSoon != expiringIDs[card.ID] {
				t.Errorf("incorrect expiry badge on unfiltered page %s for %s", p, card.Prefix)
			}
		}
	}
	q, err := url.Parse(filter + "&status=" + url.QueryEscape("已解绑"))
	if err != nil {
		t.Fatal(err)
	}
	if d := readPage(q.Query()); d.Count != 1 || len(d.Cards) != 1 || d.Cards[0].Prefix != expected[0] {
		t.Fatal("unbound card missing from composed read model")
	}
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

func TestCardExpiryFilterPresentationCapability(t *testing.T) {
	const sourceHost = "127.0.0.1:18443"
	for _, tc := range []struct {
		name, scheme, peer string
		config             *serverConfig
		markers            []string
		want               bool
	}{
		{"local workspace", "http", "127.0.0.1:12345", nil, nil, true},
		{"demo", "https", "127.0.0.1:12345", &serverConfig{demo: true}, nil, true},
		{"access", "https", "127.0.0.1:12345", &serverConfig{host: sourceHost}, nil, false},
		{"private", "https", "127.0.0.1:12345", &serverConfig{host: sourceHost}, []string{"card-expiry-filter"}, true},
		{"duplicate marker", "https", "127.0.0.1:12345", &serverConfig{host: sourceHost}, []string{"card-expiry-filter", "card-expiry-filter"}, false},
		{"untrusted peer", "https", "192.0.2.1:12345", &serverConfig{host: sourceHost}, []string{"card-expiry-filter"}, false},
		{"non-TLS", "http", "127.0.0.1:12345", &serverConfig{host: sourceHost}, []string{"card-expiry-filter"}, false},
		{"forwarded transport", "https", "127.0.0.1:12345", &serverConfig{host: sourceHost, proxy: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, []string{"card-expiry-filter"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.scheme+"://"+sourceHost+"/?view=cards", nil)
			r.RemoteAddr = tc.peer
			for _, marker := range tc.markers {
				r.Header.Add("X-Chezhi-Admin-Capability", marker)
			}
			if tc.config != nil {
				r = r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, serverRequest{config: tc.config, secure: r.TLS != nil}))
			}
			if got := cardExpiryFilterEnabled(r); got != tc.want {
				t.Fatalf("got %t want %t", got, tc.want)
			}
		})
	}
}
