package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
	"github.com/lib/pq"
)

func TestOperatorFollowup(t *testing.T) {
	checkOperatorFollowup(t, testStore(t))
}

func TestPostgresOperatorFollowup(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	checkOperatorFollowup(t, s)
}

func checkOperatorFollowup(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, beijing)
	s.now = func() time.Time { return now }
	const order = "P2 工单 & 1"
	keys, err := s.issue(7, 22, 100, "wechat", order, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := s.validate(keys[0], "synthetic-device-A"); err != nil || !result.Valid {
		t.Fatal("bind fixture", err)
	}
	now = now.Add(-time.Second)
	if _, err := s.issue(7, 1, 100, "wechat", order+"-before", "admin"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24*time.Hour + time.Second)
	if _, err := s.issue(7, 1, 100, "wechat", order+"-after", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.recordAudit("admin", "login_success", ""); err != nil {
		t.Fatal(err)
	}
	id := license.HashKey(keys[0])[:24]
	other := license.HashKey(keys[1])[:24]
	if s.pg != nil {
		pgExec(t, s, "UPDATE chezhi_cards SET prefix='AAAAA' WHERE id IN ($1,$2)", id, other)
	} else {
		for i := range s.state.Cards {
			if c := &s.state.Cards[i]; c.ID == id || c.ID == other {
				c.Prefix = "AAAAA"
			}
		}
	}
	project := func(section string, query url.Values) View {
		t.Helper()
		v := View{Section: section, Now: now}
		if s.pg == nil {
			snapshot := s.snapshot()
			v.Dashboard, v.Operations = buildDashboard(snapshot, now, testAdminReadQuery(t, query)), buildOperations(snapshot, now, section, testAdminReadQuery(t, query))
		} else if err := s.pg.dashboardPage(ctx, &v, testAdminReadQuery(t, query)); err != nil {
			t.Fatal(err)
		}
		return v
	}
	location := project("devices", url.Values{"view": {"devices"}}).Operations.Devices[0].CardURL()
	u, err := url.Parse(location)
	if err != nil || u.Path != "/" || u.Host != "" || u.Query().Get("card_id") != id || !validInspectorNavigation("GET", u.Query()) {
		t.Fatalf("incorrect device target %q", location)
	}
	inspector := project("cards", u.Query())
	inspector.Principal = Principal{Role: "owner", Name: "admin"}
	projectDeviceSummaries(&inspector)
	d := inspector.Dashboard
	if len(d.Cards) != 1 || d.Cards[0].ID != id || d.InspectorCardID != id ||
		d.Cards[0].BindingState() != "bound" || len(d.Cards[0].DeviceSummary) != 12 {
		t.Fatal("same-prefix card or device summary mismatch")
	}
	if unbound := newCardPageRow(Card{Activated: &now}); unbound.BindingState() != "unbound" {
		t.Fatal("wrong unbound card state")
	}
	viewer := project("cards", u.Query())
	viewer.Principal = Principal{Role: "viewer", Name: "reader"}
	projectDeviceSummaries(&viewer)
	if viewer.Dashboard.Cards[0].DeviceSummary != "" {
		t.Fatal("viewer received a device fingerprint")
	}
	if got := project("cards", url.Values{"view": {"cards"}, "card_id": {strings.Repeat("0", 24)}}).Dashboard.Count; got != 0 {
		t.Fatal("missing target fell back to all cards")
	}
	query := url.Values{"view": {"audit"}, "aa": {"admin"}, "ax": {"issue"}, "ar": {order}, "af": {"2027-01-01"}, "at": {"2027-01-01"}}
	audit := project("audit", query).Dashboard
	if audit.AuditCount != 22 || len(audit.Audits) != 20 || audit.AuditPages != 2 ||
		audit.AuditPage != 1 || audit.AuditPrev != "" {
		t.Fatalf("unexpected audit page/count: %d %d", audit.AuditPage, audit.AuditCount)
	}
	next, err := url.Parse(audit.AuditNext)
	query.Set("ap", "2")
	if err != nil || next.Query().Encode() != query.Encode() {
		t.Fatalf("lost audit context: %s", audit.AuditNext)
	}
	audit = project("audit", next.Query()).Dashboard
	if len(audit.Audits) != 2 || audit.AuditCount != 22 || audit.AuditPage != 2 || audit.AuditPrev == "" {
		t.Fatal("wrong second audit page")
	}
	query.Set("ac", id)
	if res := project("audit", query).Dashboard; res.AuditCount != 1 || res.Audits[0].CardID != id {
		t.Fatal("exact audit card filter failed")
	}
	query.Del("ac")
	query.Del("ar")
	if res := project("audit", query).Dashboard; res.AuditCount != 22 {
		t.Fatalf("date filter did not exclude adjacent days: %d", res.AuditCount)
	}
	if o := project("orders", url.Values{"view": {"orders"}, "oq": {"not found"}}).Operations; !o.HasAnyOrders || o.Count != 0 {
		t.Fatal("filtered empty state is indistinguishable from no orders")
	}
	w := Web{s, "secret", "csrf", "fixture.invalid"}
	call := func(method, path, role string) int {
		r := httptest.NewRequest(method, "http://"+w.host+path, nil)
		r = withPrincipal(r, Principal{Role: role, Name: "admin"})
		if s.pg != nil {
			r = r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, serverRequest{config: &serverConfig{}}))
		}
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r)
		return out.Code
	}
	for _, role := range []string{"operator", "viewer"} {
		if call("GET", audit.AuditPrev, role) != 403 || call("GET", location, role) != 200 {
			t.Fatalf("wrong permissions for %s", role)
		}
	}
	for _, bad := range []string{
		"/?view=cards&card_id=x", "/?view=cards&card_id=" + id + "&q=AAAAA",
		location + "&card_id=" + id, "/?view=orders&card_id=" + id,
		"/?view=audit&aa=a", "/?view=audit&aa=admin&aa=user", "/?view=audit&ax=reveal",
		"/?view=audit&ac=%ZZ", "/?view=audit&ar=%00", "/?view=audit&at=2027-01-00",
		"/?view=audit&af=2027-01-02&at=2027-01-01", "/?view=audit&ax=issue&ap=0",
		"/?view=audit&ax=issue&extra=1", "/?view=cards&ax=issue",
	} {
		if status := call("GET", bad, "owner"); status != 400 {
			t.Errorf("%s returned %d", bad, status)
		}
	}
	if call("POST", location, "owner") != 400 || call("POST", audit.AuditPrev, "owner") != 400 ||
		call("GET", "/?ap=1", "owner") != 200 || call("GET", "/?view=cards&q=AAAAA", "owner") != 200 {
		t.Fatal("new route permitted POST or legacy route regressed")
	}
}

func TestPostgresRecoveryProjectionPage(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	legacy, err := s.issue(30, 1, 0, "test", "legacy")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var dbName string
	if err := s.pg.db.QueryRow("SELECT current_database()").Scan(&dbName); err != nil {
		t.Fatal(err)
	}
	if err := s.pg.offlineSecurity(ctx, dbName, "test"); err != nil {
		t.Fatal(err)
	}
	role := "incident_p2_" + randomToken()[:16]
	quotedRole := pq.QuoteIdentifier(role)
	pgExec(t, s, "CREATE ROLE "+quotedRole+" LOGIN")
	defer func() {
		pgExec(t, s, "RESET ROLE")
		pgExec(t, s, "DROP OWNED BY "+quotedRole)
		pgExec(t, s, "DROP ROLE "+quotedRole)
	}()
	grants, err := os.ReadFile("migration/postgres_runtime_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, s, strings.ReplaceAll(string(grants), "chezhi_runtime", quotedRole))
	ring, err := cardvault.NewKeyRing(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.pg.migrateCardRecovery(ctx, dbName, role, ring); err != nil {
		t.Fatal(err)
	}
	var namespaceBytes []byte
	if err := s.pg.db.QueryRow("SELECT namespace FROM chezhi_card_recovery.policy").Scan(&namespaceBytes); err != nil {
		t.Fatal(err)
	}
	var namespace proof.Digest
	copy(namespace[:], namespaceBytes)
	s.pg.cardVault = &cardRecoveryStore{namespace: namespace, vault: ring}
	if _, err = s.issue(30, 100, 1, "test", "sealed"); err != nil {
		t.Fatal(err)
	}
	w := Web{s, "secret", "csrf", "fixture.invalid"}
	view := View{Section: "cards", Now: s.now(), Principal: Principal{Role: "owner", Name: "admin"}, CardRecoveryEnabled: true}
	s.pg.db.SetMaxOpenConns(1)
	pgExec(t, s, "SET ROLE "+quotedRole)
	if err := s.pg.dashboardPage(ctx, &view, testAdminReadQuery(t, url.Values{"view": {"cards"}})); err != nil {
		t.Fatal(err)
	}
	if len(view.Dashboard.Cards) != 20 || view.Dashboard.Count != 101 {
		t.Fatal("wrong fixture page size")
	}
	started := time.Now()
	for i := 0; i < 20; i++ {
		w.projectRecoveryStates(ctx, &view)
		for _, c := range view.Dashboard.Cards {
			if c.RecoveryState != "sealed" {
				t.Fatalf("expected batch flag, got %q", c.RecoveryState)
			}
		}
	}
	t.Logf("20 projections × 20 cards from 101-card fixture: %s", time.Since(started))
	legacyID := license.HashKey(legacy[0])[:24]
	view.Dashboard.Cards = []cardPageRow{{ID: legacyID}}
	w.projectRecoveryStates(ctx, &view)
	if view.Dashboard.Cards[0].RecoveryState != "missing" {
		t.Fatal("legacy card absent from the vault must be marked missing")
	}
	if _, err := s.pg.db.Exec("SELECT 1 FROM chezhi_card_recovery.reveal_audit"); err == nil {
		t.Fatal("runtime unexpectedly has access to read reveal audit")
	}
	pgExec(t, s, "RESET ROLE")
	var reveals int
	if err := s.pg.db.QueryRow("SELECT count(*) FROM chezhi_card_recovery.reveal_audit").Scan(&reveals); err != nil || reveals != 0 {
		t.Fatal("metadata read unexpectedly wrote a reveal audit entry", err)
	}
	pgExec(t, s, "INSERT INTO chezhi_card_recovery.expected(card_id) VALUES ($1)", legacyID)
	w.projectRecoveryStates(ctx, &view)
	if view.Dashboard.Cards[0].RecoveryState != "unavailable" {
		t.Fatal("inventory mismatch must be unavailable")
	}
	pgExec(t, s, "ALTER TABLE chezhi_card_recovery.sealed RENAME TO unavailable_fixture")
	w.projectRecoveryStates(ctx, &view)
	if view.Dashboard.Cards[0].RecoveryState != "unavailable" {
		t.Fatal("failed metadata read did not leave the page with unavailable state")
	}
	view.Principal = Principal{Role: "viewer", Name: "reader"}
	w.projectRecoveryStates(ctx, &view)
	if view.Dashboard.Cards[0].RecoveryState != "forbidden" {
		t.Fatal("viewer received metadata state")
	}
	view.Principal = Principal{Role: "owner", Name: "admin"}
	view.CardRecoveryEnabled = false
	w.projectRecoveryStates(ctx, &view)
	if view.Dashboard.Cards[0].RecoveryState != "disabled" {
		t.Fatal("disabled environment received wrong status")
	}
}
