package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCardPageProjectionContract(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	expires := now.Add(expiringWithinWindow)
	device := strings.Repeat("b", 64)
	hash := strings.Repeat("a", 64)
	card := Card{
		ID: hash[:24], Hash: hash, Prefix: "ABCDE", Days: 30, SaleRef: "test-order",
		Channel: "wechat", AmountCents: 100, Created: now,
		Activated: &now, Expires: &expires, Device: device,
	}
	state := State{Cards: []Card{card}}
	query := testAdminReadQuery(t, url.Values{"view": {"cards"}, "card_id": {card.ID}})
	dashboard := buildDashboard(state, now, query)
	if len(dashboard.Cards) != 1 {
		t.Fatal("expected exactly one card")
	}
	row := dashboard.Cards[0]
	if !row.ExpiringSoon || !row.Device || row.BindingState() != "bound" ||
		row.OrderURL() != exactOrderURL(card.SaleRef) ||
		cardPageStatus(row, expires) != cardStatus(card, expires) {
		t.Fatalf("incorrect card projection: %+v", row)
	}

	for _, role := range []string{"owner", "viewer"} {
		t.Run(role, func(t *testing.T) {
			v := View{Section: "cards", Now: now, Dashboard: buildDashboard(state, now, query),
				Principal: Principal{Role: role, Name: "admin"}}
			projectDeviceSummaries(&v)
			var html bytes.Buffer
			if err := page.Execute(&html, v); err != nil {
				t.Fatal(err)
			}
			body := html.String()
			if !strings.Contains(body, "ABCDE") || strings.Contains(body, hash) || strings.Contains(body, device) {
				t.Fatal("missing card prefix or exposed full card/device hash")
			}
			if strings.Contains(body, `name="action" value="unbind"`) != (role == "owner") {
				t.Fatal("incorrect unbind control visibility")
			}
			if strings.Contains(body, "data-inspect-card") &&
				strings.Contains(body, `data-device-summary="`+device[:12]+`"`) != (role == "owner") {
				t.Fatal("incorrect inspector fingerprint visibility")
			}
		})
	}

	raw, err := json.Marshal(state.Cards[0])
	const persisted = `{"id":"aaaaaaaaaaaaaaaaaaaaaaaa","hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","prefix":"ABCDE","days":30,"sale_ref":"test-order","channel":"wechat","amount_cents":100,"created":"2026-12-31T00:00:00Z","activated":"2026-12-31T00:00:00Z","expires":"2027-01-07T00:00:00Z","device_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","revoked":false}`
	if err != nil || string(raw) != persisted {
		t.Fatalf("persisted card format changed: %s, %v", raw, err)
	}
}
