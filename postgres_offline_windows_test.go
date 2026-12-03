package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestPostgresWindowsDesktopOfflineLifecycle(t *testing.T) {
	desktop := os.Getenv("CHEZHI_WINDOWS_OFFLINE_FIXTURE")
	if runtime.GOOS != "windows" || desktop == "" {
		t.Skip("Windows desktop fixture executable is required")
	}
	store, _ := postgresFixture(t)
	pgInitialize(t, store)
	ctx := context.Background()
	const password = "isolated Windows offline owner password"
	if err := store.pg.initializeOwner(ctx, password); err != nil {
		t.Fatal(err)
	}
	var dbname string
	if err := store.pg.db.QueryRow("SELECT current_database()").Scan(&dbname); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.pg.setSigningPolicy(ctx, dbname, "none", hex.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
	policy, err := readSigningPolicy(ctx, store.pg.db)
	if err != nil || policy == nil {
		t.Fatal("signing policy", err)
	}
	ledger, err := os.ReadFile("migration/offline-activation/ledger.sql")
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, store, string(ledger))
	signer := &serverSigner{policy: *policy, private: private}
	gateway := newAdminGateway(Web{store, "", "fixture-root", "fixture.invalid"})
	if gateway.loadErr != nil {
		t.Fatal(gateway.loadErr)
	}
	token := randomToken()
	if err := store.pg.createSharedSession(ctx, "", token, "admin", "owner", gateway.revisions["admin"]); err != nil {
		t.Fatal(err)
	}
	owner := context.WithValue(ctx, accountRevisionKey{}, gateway.accountRevision)
	owner = context.WithValue(owner, sharedSessionKey{}, digestSecret(token))
	cards, err := store.issue(7, 1, 100, "test", "windows-offline-fixture")
	if err != nil || len(cards) != 1 {
		t.Fatal("fixture card", err)
	}
	cardHash, err := hex.DecodeString(license.HashKey(cards[0]))
	if err != nil {
		t.Fatal(err)
	}
	var id proof.LicenseID
	copy(id[:], cardHash)

	cfg := &serverConfig{secure: true, signer: signer, licenseRate: 60, publicRate: 240}
	var unreachable atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unreachable.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		settings := serverRequest{config: cfg, source: digestSecret("windows-offline-fixture"),
			id: "windows-offline-fixture", secure: r.TLS != nil}
		Web{s: store}.licenseV2(w, r.WithContext(context.WithValue(r.Context(), serverRequestKey{}, settings)))
	}))
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("fixture.txt", []byte(fmt.Sprintf("%s\n%x\n%x\n", server.URL, policy.scope.Deployment, public)))
	write("fixture-ca.cer", server.Certificate().Raw)
	write("fixture-card.txt", []byte(cards[0]))
	run := func(stage string) error {
		stageContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		command := exec.CommandContext(stageContext, desktop, "--postgres-offline", stage, dir)
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w\n%s", stage, err, output)
		}
		if !strings.Contains(string(output), "POSTGRES_DESKTOP_"+stage+"_PASS") {
			return fmt.Errorf("%s: missing completion marker\n%s", stage, output)
		}
		t.Log(strings.TrimSpace(string(output)))
		return nil
	}
	step := func(stage string) {
		t.Helper()
		if err := run(stage); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := run("cleanup"); err != nil {
			t.Error(err)
		}
	})
	issue := func(file string) {
		t.Helper()
		requestFile := filepath.Join(dir, "request.hex")
		text, err := os.ReadFile(requestFile)
		if err != nil {
			t.Fatal(err)
		}
		request, err := hex.DecodeString(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatal(err)
		}
		var epoch uint64
		if err := store.pg.db.QueryRow("SELECT auth_epoch FROM chezhi_cards WHERE id=$1", hex.EncodeToString(id[:])).Scan(&epoch); err != nil {
			t.Fatal(err)
		}
		grant, err := store.pg.issueOfflineGrant(owner, id, epoch, request, password, signer)
		if err != nil {
			t.Fatal(err)
		}
		write(file, grant)
		if err := os.Remove(requestFile); err != nil {
			t.Fatal(err)
		}
	}
	unreachable.Store(true)
	step("request")
	issue("initial.czlicense")
	step("import")
	step("reopen")
	unreachable.Store(false)
	step("online")
	step("request")
	issue("same.czlicense")
	if err := store.change(hex.EncodeToString(id[:]), "unbind"); err != nil {
		t.Fatal(err)
	}
	step("denied")
	unreachable.Store(true)
	step("blocked")
	step("request")
	issue("recovery.czlicense")
	step("recover")
	unreachable.Store(false)
	step("online")
}
