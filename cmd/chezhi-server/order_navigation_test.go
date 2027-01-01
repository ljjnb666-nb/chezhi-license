package main

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestOrderNavigation(t *testing.T) {
	checkOrderNavigation(t, testStore(t))
}

func TestPostgresOrderNavigation(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	checkOrderNavigation(t, s)
}

func checkOrderNavigation(t *testing.T, s *Store) {
	t.Helper()
	const ref = "Case 工单 #1 & x"
	for i := 0; i < 23; i++ {
		name := ref + strconv.Itoa(i)
		if i == 0 {
			name = ref
		}
		if _, err := s.issue(7, 1, 100, "wechat", name); err != nil {
			t.Fatal(err)
		}
	}
	countOrders := func(q url.Values) Operations {
		t.Helper()
		if s.pg == nil {
			return buildOperations(s.snapshot(), s.now(), "orders", testAdminReadQuery(t, q))
		}
		v := View{Section: "orders", Now: s.now()}
		if err := s.pg.dashboardPage(context.Background(), &v, testAdminReadQuery(t, q)); err != nil {
			t.Fatal(err)
		}
		return v.Operations
	}
	parse := func(link string) url.Values {
		t.Helper()
		u, err := url.Parse(link)
		if err != nil || u.Host != "" || u.Path != "/" || u.Fragment != "" {
			t.Fatalf("invalid generated local URL: %q", link)
		}
		return u.Query()
	}
	originating := url.Values{"view": {"orders"}, "oq": {"Case 工单"}, "oc": {"wechat"}, "op": {"2"}}
	list := countOrders(originating)
	if list.Page != 2 || list.Pages != 2 || list.Count != 23 || len(list.Orders) != 3 {
		t.Fatalf("unexpected order pagination: %+v", list)
	}
	for _, row := range list.Orders {
		down := parse(row.CardsURL)
		d := dashboardFilters("", testAdminReadQuery(t, down))
		if down.Get("order_ref") != row.Ref || !acceptsOrderNavigation("GET", down) ||
			parse(d.OrderReturnURL()).Encode() != originating.Encode() {
			t.Fatalf("roundtrip mismatch: %s -> %s", row.CardsURL, d.OrderReturnURL())
		}
		d.ExpiringWithin = "7d"
		d.Page, d.Pages = 1, 2
		d.addLinks()
		for _, link := range []string{d.StatusURL("已激活"), d.ExpiryURL(), d.Next, d.CardActionURL()} {
			q := parse(link)
			if q.Get("order_ref") != row.Ref || cloneOrderListContext(q).Encode() != d.CardOrderContext.Encode() {
				t.Fatalf("lost filter context: %s", link)
			}
		}
		if !acceptsOrderNavigation("POST", parse(d.CardActionURL())) || parse(d.CardActionURL()).Has(expiringWithinParam) {
			t.Fatalf("invalid mutation URL: %s", d.CardActionURL())
		}
	}
	exact := countOrders(parse(newCardPageRow(Card{SaleRef: ref}).OrderURL()))
	if exact.Count != 1 || len(exact.Orders) != 1 || exact.Orders[0].Ref != ref || exact.Orders[0].Count != 1 {
		t.Fatalf("exact results: %+v", exact)
	}
	deep := dashboardFilters("", testAdminReadQuery(t, parse(exact.Orders[0].CardsURL)))
	if deep.OrderReturnURL() != exactOrderURL(ref) || len(deep.CardOrderContext) != 0 {
		t.Fatalf("unexpected direct return target: %q", deep.OrderReturnURL())
	}
	if o := countOrders(parse(exactOrderURL(strings.ToLower(ref)))); o.Count != 0 || len(o.Orders) != 0 {
		t.Fatal("case variant matched an exact order")
	}

	w := Web{s, "secret", "csrf", "127.0.0.1:12345"}
	request := func(method, path, role string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+w.host+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("admin", "secret")
		ctx := context.WithValue(r.Context(), principalKey{}, Principal{Role: role, Name: "fixture"})
		if s.pg != nil {
			r.Header.Set("Origin", "http://"+w.host)
			ctx = context.WithValue(ctx, serverRequestKey{}, serverRequest{config: &serverConfig{origin: "http://" + w.host}})
		}
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r.WithContext(ctx))
		return out
	}
	for _, role := range []string{"owner", "operator", "viewer"} {
		if res := request("GET", exactOrderURL(ref), role, nil); res.Code != 200 ||
			strings.Contains(res.Body.String(), ref+"1") {
			t.Fatalf("exact order request for %s: %d", role, res.Code)
		}
	}
	for _, path := range []string{
		"/?view=orders&order_exact=", "/?view=orders&order_exact=%zz", "/?view=orders&order_exact=%FF",
		"/?view=orders&order_exact=a&order_exact=b", "/?view=orders&order_exact=a&oq=b",
		"/?view=orders&order_exact=a&return=https://invalid.example", "/?view=cards&order_exact=a",
		"/?view=cards&oq=a", "/?view=cards&order_ref=a&op=01", "/?view=cards&order_ref=a&op=0",
		"/?view=cards&order_ref=a&oc=bogus", "/?view=cards&order_ref=a&oq=%00",
		"/?view=cards&order_ref=a&oq=x&oq=y", "/?view=cards&view=cards&order_ref=a&op=1",
		"/?view=cards&order_ref=a&op=1&return=https://invalid.example",
	} {
		if res := request("GET", path, "owner", nil); res.Code != 400 {
			t.Errorf("GET %s: got %d, want 400", path, res.Code)
		}
	}
	form := url.Values{"action": {"issue"}, "csrf": {"csrf"}, "preset": {"7"}, "quantity": {"1"},
		"sale_ref": {ref}, "channel": {"wechat"}, "amount_yuan": {"1.00"}, "confirmed": {"yes"}}
	if res := request("POST", "/?view=issue", "viewer", form); res.Code != 403 {
		t.Errorf("viewer can issue: %d", res.Code)
	}
	if res := request("POST", "/?view=issue", "operator", form); res.Code != 200 ||
		!strings.Contains(res.Body.String(), "该订单已生成卡密") ||
		strings.Contains(res.Body.String(), "本次生成的卡密") {
		t.Fatalf("duplicate order response: %d", res.Code)
	}
	if repeated := countOrders(parse(exactOrderURL(ref))); repeated.Orders[0].Count != 1 {
		t.Fatal("duplicate submission added a card")
	}
	state, _, err := s.readView(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	var cardID string
	for _, card := range state.Cards {
		if card.SaleRef == ref {
			cardID = card.ID
		}
	}
	if cardID == "" {
		t.Fatal("exact fixture card missing")
	}
	action := orderLink(url.Values{"view": {"cards"}, "order_ref": {ref}, "oq": {"Case 工单"}, "op": {"2"}})
	change := url.Values{"action": {"revoke"}, "csrf": {"csrf"}, "id": {cardID}}
	for _, role := range []string{"operator", "viewer"} {
		if res := request("POST", action, role, change); res.Code != 403 {
			t.Errorf("card mutation for %s: %d", role, res.Code)
		}
	}
	if res := request("POST", action, "owner", change); res.Code != 200 {
		t.Fatalf("owner card mutation: %d", res.Code)
	}
	if got := countOrders(parse(exactOrderURL(ref))).Orders[0]; got.Revoked != 1 || got.Count != 1 {
		t.Fatalf("unexpected effect of card mutation: %+v", got)
	}
}

func testAdminReadQuery(t testing.TB, q url.Values) adminReadQuery {
	t.Helper()
	parsed, ok := parseAdminReadQuery("GET", q)
	if !ok {
		t.Fatalf("invalid read fixture: %s", q.Encode())
	}
	return parsed
}

func acceptsOrderNavigation(method string, q url.Values) bool {
	_, ok := parseAdminReadQuery(method, q)
	return ok
}
