package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	"chezhi.local/licenseprototype/internal/licenseclient"
	"chezhi.local/licenseprototype/internal/proof"
	"github.com/lib/pq"
)

func TestOwnerRecoveryRequiresLocalURL(t *testing.T) {
	for _, good := range []string{"postgres://migrator@127.0.0.1/db?sslmode=disable", "postgresql://migrator@[::1]:5432/db"} {
		if err := checkOwnerRecoveryURL(good); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"host=127.0.0.1", "postgres://migrator@db.example/db", "postgres://127.0.0.1/db",
		"postgres://migrator@127.0.0.1/db?host=example", "postgres://migrator@127.0.0.1/db?sslmode=require&sslmode=disable"} {
		if checkOwnerRecoveryURL(bad) == nil {
			t.Fatal("unsafe recovery target accepted")
		}
	}
}

func TestPostgresOwnerRecovery(t *testing.T) {
	ctx := context.Background()
	s, dsn := postgresFixture(t)
	pgInitialize(t, s)
	p := s.pg
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	target := ownerRecoveryTarget{database: strings.TrimPrefix(u.Path, "/")}
	oldPassword, newPassword := randomToken(), randomToken()
	if err := p.offlineSecurity(ctx, target.database, "server"); err != nil {
		t.Fatal(err)
	}
	if err := p.initializeOwner(ctx, oldPassword); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.setSigningPolicy(ctx, target.database, "none", hex.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
	policy, err := readSigningPolicy(ctx, p.db)
	if err != nil || policy == nil {
		t.Fatal("signing policy unavailable", err)
	}
	target.deployment = hex.EncodeToString(policy.scope.Deployment[:])

	cards, err := s.issue(30, 1, 500, "test", "owner-recovery-test")
	if err != nil || len(cards) != 1 {
		t.Fatal("synthetic card issue failed", err)
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &serverConfig{secure: true, csrf: randomToken(), loginRate: 5, licenseRate: 60, publicRate: 240, signer: &serverSigner{policy: *policy, private: private}}
	router := &serverRouter{config: config, pg: p, gateway: newAdminGateway(Web{s, "", config.csrf, ""}),
		admin: make(chan struct{}, 8), adminIssue: make(chan struct{}, 1), public: make(chan struct{}, 3)}
	server := httptest.NewUnstartedServer(router)
	config.host = server.Listener.Addr().String()
	config.origin = "https://" + config.host
	router.gateway.w.host = config.host
	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := licenseclient.New(server.URL, policy.scope, public, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Authorize(ctx, proof.Activate, cards[0], device); err != nil {
		t.Fatal("real V2 activation before maintenance failed", err)
	}

	browser := server.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	send := func(method, path string, form url.Values, session *http.Cookie) (int, []*http.Cookie, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			req.Header.Set("Origin", server.URL)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if session != nil {
			req.AddCookie(session)
		}
		res, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal("HTTP response unreadable", err)
		}
		return res.StatusCode, res.Cookies(), string(body)
	}
	login := func(password string, want int) []*http.Cookie {
		t.Helper()
		status, _, body := send(http.MethodGet, "/login", nil, nil)
		if status != http.StatusOK {
			t.Fatal("login form unavailable")
		}
		_, form, found := strings.Cut(body, `name="login_csrf" value="`)
		token, _, closed := strings.Cut(form, `"`)
		if !found || !closed || token == "" {
			t.Fatal("login form token missing")
		}
		code, cookies, _ := send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {password}, "login_csrf": {token}}, nil)
		if code != want {
			t.Fatalf("unexpected login status %d, want %d", code, want)
		}
		return cookies
	}
	oldCookie := login(oldPassword, http.StatusSeeOther)[0]
	revBefore, err := p.accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	business := func() []string {
		t.Helper()
		tables := []string{"chezhi_cards", "chezhi_orders", "chezhi_plans", "chezhi_secure_bindings",
			"chezhi_signing_policy", "chezhi_signing_history", "chezhi_deployment"}
		result := make([]string, 0, len(tables))
		for _, table := range tables {
			var value string
			q := "SELECT COALESCE(string_agg(row_to_json(d)::text, E'\\n' ORDER BY row_to_json(d)::text),'') FROM " + pq.QuoteIdentifier(table) + " d"
			if err := p.db.QueryRowContext(ctx, q).Scan(&value); err != nil {
				t.Fatal("business snapshot failed", err)
			}
			result = append(result, value)
		}
		return result
	}
	originalBusiness := business()
	neverRead := func() ([]byte, error) {
		t.Error("rejected recovery reached password prompt")
		return nil, errors.New("unexpected prompt")
	}
	for _, wrong := range []ownerRecoveryTarget{{"wrong", target.deployment}, {target.database, strings.Repeat("1", 64)}} {
		if err := p.recoverOwner(ctx, wrong, neverRead); err == nil {
			t.Fatal("wrong target accepted")
		}
	}

	role, roleSecret := "m861_runtime_"+randomToken()[:12], randomToken()
	pgExec(t, s, "CREATE ROLE "+pq.QuoteIdentifier(role)+" LOGIN PASSWORD "+pq.QuoteLiteral(roleSecret))
	t.Cleanup(func() {
		pgExec(t, s, "DROP OWNED BY "+pq.QuoteIdentifier(role))
		pgExec(t, s, "DROP ROLE "+pq.QuoteIdentifier(role))
	})
	grants, err := os.ReadFile("migration/postgres_runtime_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, s, strings.ReplaceAll(string(grants), "chezhi_runtime", pq.QuoteIdentifier(role)))
	u.User = url.UserPassword(role, roleSecret)
	runtime, err := openPostgres(ctx, u.String())
	if err != nil {
		t.Fatal("could not connect as runtime fixture")
	}
	defer runtime.db.Close()
	if err := runtime.verifyDatabase(ctx, "--runtime"); err != nil {
		t.Fatal("runtime fixture lacks normal application grants", err)
	}
	if err := runtime.recoverOwner(ctx, target, neverRead); err == nil {
		t.Fatal("runtime role recovered administrator")
	}

	lease, _, _, err := acquireDeployment(ctx, p.db, "server")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.recoverOwner(ctx, target, neverRead); err == nil {
		closeDeploymentConnection(lease)
		t.Fatal("recovery accepted while server lease was held")
	}
	closeDeploymentConnection(lease)
	readNew := func() ([]byte, error) { return []byte(newPassword), nil }
	pgExec(t, s, "ALTER TABLE chezhi_audit ADD CONSTRAINT recovery_rollback_fixture CHECK (actor <> 'local_operator') NOT VALID")
	if err := p.recoverOwner(ctx, target, readNew); err == nil {
		t.Fatal("recovery succeeded despite audit write failure")
	}
	pgExec(t, s, "ALTER TABLE chezhi_audit DROP CONSTRAINT recovery_rollback_fixture")
	afterFailure, err := p.accounts(ctx)
	if err != nil || !reflect.DeepEqual(revBefore, afterFailure) {
		t.Fatal("owner or account revision changed on rollback", err)
	}
	if _, err := p.sharedSession(ctx, oldCookie.Value); err != nil {
		t.Fatal("rollback did not restore old session", err)
	}

	if err := p.recoverOwner(ctx, target, func() ([]byte, error) {
		if err := p.recoverOwner(ctx, target, neverRead); err == nil {
			t.Fatal("concurrent recovery accepted")
		}
		return readNew()
	}); err != nil {
		t.Fatal("owner recovery failed", err)
	}
	if after, err := p.accounts(ctx); err != nil || after.revision != revBefore.revision+1 {
		t.Fatal("owner account revision did not advance once", err)
	}
	if _, err := p.sharedSession(ctx, oldCookie.Value); !errors.Is(err, errSessionInvalid) {
		t.Fatal("prior administrator session survived recovery")
	}
	if got, _, _ := send(http.MethodGet, "/", nil, oldCookie); got != http.StatusSeeOther {
		t.Fatalf("old browser session still accepted: %d", got)
	}
	login(oldPassword, http.StatusUnauthorized)
	newCookie := login(newPassword, http.StatusSeeOther)[0]
	if got, _, _ := send(http.MethodGet, "/", nil, newCookie); got != http.StatusOK {
		t.Fatalf("new administrator session did not reach dashboard: %d", got)
	}
	if !reflect.DeepEqual(originalBusiness, business()) {
		t.Fatal("recovery modified business state, signing policy, or deployment identity")
	}
	var audits int
	if err := p.db.QueryRowContext(ctx, "SELECT count(*) FROM chezhi_audit WHERE actor='local_operator' AND action='password_changed'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal("expected exactly one compatible recovery audit", err)
	}
	if _, err := client.Authorize(ctx, proof.Validate, cards[0], device); err != nil {
		t.Fatal("existing bound client failed strict V2 authorization after reset", err)
	}
	if err := p.verifyDatabase(ctx, "--migrator"); err != nil {
		t.Fatal("post-recovery database integrity failed", err)
	}
}
