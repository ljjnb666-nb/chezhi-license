package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAuditAdminOrderSelectionAndRetainedIssue(t *testing.T) {
	s := testStore(t)
	w := Web{s, "secret", "audit-csrf", "127.0.0.1:12345"}
	call := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+w.host+path, strings.NewReader(form.Encode()))
		r.SetBasicAuth("admin", "secret")
		r.Header.Set("Origin", "http://"+w.host)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r)
		return out
	}
	f := url.Values{"action": {"issue"}, "csrf": {w.csrf}, "preset": {"7"}, "quantity": {"2"}, "sale_ref": {"工单17"}, "channel": {"wechat"}, "amount_yuan": {"10.25"}}
	failed := call("POST", "/?view=issue", f)
	for _, frag := range []string{`data-retained="yes"`, `value="7" data-price="" selected`, `value="2" required`, `value="工单17"`, `value="wechat" selected`, `value="10.25" required`, "请先确认订单信息"} {
		if failed.Code != 200 || !strings.Contains(failed.Body.String(), frag) {
			t.Fatalf("issue response missing %q (status=%d) body=%s", frag, failed.Code, failed.Body.String())
		}
	}
	if strings.Contains(failed.Body.String(), `value="yes" checked`) || len(s.snapshot().Cards) != 0 {
		t.Fatal("confirmation or data was persisted")
	}
	f.Set("confirmed", "yes")
	for _, ref := range []string{"工单17", "工单170"} {
		f.Set("sale_ref", ref)
		if response := call("POST", "/?view=issue", f); !strings.Contains(response.Body.String(), "本次生成的卡密") {
			t.Fatal("fixture issue failed")
		}
	}
	const correct = "/?view=cards&order_ref="
	exact := call("GET", correct+url.QueryEscape("工单17"), nil)
	if exact.Code != 200 || !strings.Contains(exact.Body.String(), "匹配 2 张卡密") || strings.Contains(exact.Body.String(), "工单170") {
		t.Fatal("exact order must only show the matching order")
	}
	if out := call("GET", "/?view=cards&q="+url.QueryEscape("工单17"), nil); !strings.Contains(out.Body.String(), "匹配 4 张卡密") {
		t.Fatal("loose search must still match both orders")
	}
	if call("GET", correct, nil).Code != 400 || call("GET", correct+"foo&order_ref=bar", nil).Code != 400 {
		t.Fatal("malformed exact filter must not fall back to all cards")
	}
}

func TestAuditProductionNavigationMatchesGateway(t *testing.T) {
	for _, section := range []string{"plans", "settings"} {
		var out strings.Builder
		if err := page.Execute(&out, View{Section: section, Production: true, Plans: defaultPlans(), Principal: Principal{Role: "owner"}}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), `href="/purchase"`) || strings.Contains(out.String(), `href="/activate"`) {
			t.Fatalf("unroutable link in %s", section)
		}
	}
}
