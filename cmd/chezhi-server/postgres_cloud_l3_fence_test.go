package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

// A real PostgreSQL role fence on disposable databases only. NOLOGIN is
// durable but does not end existing sessions; those must be terminated and
// verified absent before a final dump. This is not a cross-host/key fence or
// a production migration command.
func TestPostgresCloudL3RuntimeRoleFence(t *testing.T) {
	container := os.Getenv("CHEZHI_TEST_POSTGRES_CONTAINER")
	if container == "" {
		t.Skip("native isolated PostgreSQL container required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	source, srcDSN := postgresFixture(t)
	target, dstDSN := postgresFixture(t)
	pgInitialize(t, source)
	dbName := func(s *Store) string {
		t.Helper()
		var name string
		if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil ||
			!strings.HasPrefix(name, "chezhi_test_") {
			t.Fatal("not a disposable database")
		}
		return name
	}
	src, dst := dbName(source), dbName(target)
	if src == dst {
		t.Fatal("source and target alias")
	}
	if err := source.pg.offlineSecurity(ctx, src, "test"); err != nil {
		t.Fatal("source mode", err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.pg.setSigningPolicy(ctx, src, "none", hex.EncodeToString(pub)); err != nil {
		t.Fatal("source policy", err)
	}
	original, err := readSigningPolicy(ctx, source.pg.db)
	if err != nil || original == nil {
		t.Fatal("original policy", err)
	}
	// Actual signer loader, synthetic temporary seed only. The source
	// and destination paths are distinct; no actual production key is used.
	sourceKey := filepath.Join(t.TempDir(), "signing-seed")
	targetKey := filepath.Join(t.TempDir(), "signing-seed")
	if err := os.WriteFile(sourceKey, []byte(hex.EncodeToString(private.Seed())+"\n"), 0600); err != nil {
		t.Fatal("fixture key file", err)
	}
	t.Setenv("CHEZHI_SIGNING_KEY_FILE", sourceKey)
	cachedSigner, err := source.pg.configureSigner(ctx)
	if err != nil || cachedSigner == nil || cachedSigner.policy.scope != original.scope {
		t.Fatal("source signer startup", err)
	}
	grants, err := os.ReadFile("migration/postgres_runtime_grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	createRuntime := func(s *Store, dsn string) (string, string) {
		t.Helper()
		role, password := "l3_fence_"+randomToken()[:16], randomToken()
		quoted := pq.QuoteIdentifier(role)
		pgExec(t, s, "CREATE ROLE "+quoted+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD "+pq.QuoteLiteral(password))
		t.Cleanup(func() {
			pgExec(t, s, "DROP OWNED BY "+quoted)
			pgExec(t, s, "DROP ROLE "+quoted)
		})
		pgExec(t, s, strings.ReplaceAll(string(grants), "chezhi_runtime", quoted))
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("fixture DSN")
		}
		u.User = url.UserPassword(role, password)
		return role, u.String()
	}
	sourceRole, runtimeDSN := createRuntime(source, srcDSN)
	runtime, err := openPostgres(ctx, runtimeDSN)
	if err != nil {
		t.Fatal("source runtime login", err)
	}
	defer runtime.db.Close()
	var actual string
	if err := runtime.db.QueryRowContext(ctx, "SELECT current_user").Scan(&actual); err != nil || actual != sourceRole {
		t.Fatal("runtime identity mismatch", err)
	}
	// Confirm that this is a real writer, not a read-only test credential.
	// Unconfigured plans legitimately have NULL prices. Seed exactly one
	// existing plan in the isolated DB; do not change production defaults.
	const days = 30
	cents := 100
	result, err := source.pg.db.ExecContext(ctx, "UPDATE chezhi_plans SET cents=$1 WHERE days=$2", cents, days)
	if err != nil {
		t.Fatal("plan seed", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected exactly one seeded plan", n, err)
	}
	if _, err := runtime.db.ExecContext(ctx, "UPDATE chezhi_plans SET cents=cents+1 WHERE days=$1", days); err != nil {
		t.Fatal("runtime pre-fence write", err)
	}
	cents++
	readPlan := func(s *Store, want int) {
		t.Helper()
		var got int
		if err := s.pg.db.QueryRowContext(ctx, "SELECT cents FROM chezhi_plans WHERE days=$1", days).Scan(&got); err != nil || got != want {
			t.Fatal("plan value mismatch", got, want, err)
		}
	}
	readPlan(source, cents)

	// Inject an abandoned in-flight writer. The backend, not a mock,
	// must roll back its uncommitted change when the session is terminated.
	pending, err := runtime.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("pending writer", err)
	}
	defer pending.Rollback()
	var pid int
	if err := pending.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal("pending writer identity", err)
	}
	if _, err := pending.ExecContext(ctx, "UPDATE chezhi_plans SET cents=cents+100 WHERE days=$1", days); err != nil {
		t.Fatal("pending write", err)
	}

	// An interrupted, rolled-back role change must not be treated as
	// a completed fence. Only committed NOLOGIN plus session drain counts.
	fence, err := source.pg.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fence.Rollback()
	statement := "ALTER ROLE " + pq.QuoteIdentifier(sourceRole) + " NOLOGIN"
	if _, err := fence.ExecContext(ctx, statement); err != nil {
		t.Fatal("uncommitted fence", err)
	}
	if err := fence.Rollback(); err != nil {
		t.Fatal(err)
	}
	probe, err := openPostgres(ctx, runtimeDSN)
	if err != nil {
		t.Fatal("rollback unexpectedly blocked login", err)
	}
	probe.db.Close()
	if _, err := source.pg.db.ExecContext(ctx, statement); err != nil {
		t.Fatal("durable NOLOGIN", err)
	}
	var login bool
	if err := source.pg.db.QueryRowContext(ctx, "SELECT rolcanlogin FROM pg_roles WHERE rolname=$1", sourceRole).Scan(&login); err != nil || login {
		t.Fatal("role still enabled", err)
	}
	// NOLOGIN alone is insufficient: the old backend still exists.
	var alive bool
	if err := source.pg.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND usename=$2)", pid, sourceRole).Scan(&alive); err != nil || !alive {
		t.Fatal("fixture did not retain pre-existing session", err)
	}
	rows, err := source.pg.db.QueryContext(ctx, "SELECT pid FROM pg_stat_activity WHERE usename=$1 AND datname=$2", sourceRole, src)
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		pids = append(pids, id)
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil || len(pids) == 0 {
		t.Fatal("missing old sessions", rowErr)
	}
	for _, id := range pids {
		var terminated bool
		if err := source.pg.db.QueryRowContext(ctx, "SELECT pg_terminate_backend($1,5000)", id).Scan(&terminated); err != nil || !terminated {
			t.Fatal("old runtime session not terminated", err)
		}
	}
	if err := pending.Commit(); err == nil {
		t.Fatal("terminated transaction unexpectedly committed")
	}
	assertFenced := func() {
		t.Helper()
		var count int
		if err := source.pg.db.QueryRowContext(ctx, "SELECT count(*) FROM pg_stat_activity WHERE usename=$1", sourceRole).Scan(&count); err != nil || count != 0 {
			t.Fatal("old role still has sessions", count, err)
		}
		if p, err := openPostgres(ctx, runtimeDSN); err == nil {
			p.db.Close()
			t.Fatal("old role reconnected")
		}
		readPlan(source, cents)
	}
	assertFenced()
	if _, err := runtime.db.ExecContext(ctx, "UPDATE chezhi_plans SET cents=cents+100 WHERE days=$1", days); err == nil {
		t.Fatal("old pool regained writes")
	}

	// Moving the fixture key disables a fresh source signer, but an already
	// loaded key remains in memory. Never mistake filesystem absence for
	// proof that a running process is unable to sign.
	if err := os.Rename(sourceKey, targetKey); err != nil {
		t.Fatal("fixture key custody move", err)
	}
	if signer, err := source.pg.configureSigner(ctx); err == nil || signer != nil {
		t.Fatal("fresh source signer accepted missing key", err)
	}
	message := []byte("L3 fixture only: cached signer custody boundary")
	if !ed25519.Verify(pub, message, ed25519.Sign(cachedSigner.private, message)) {
		t.Fatal("fixture failed to expose retained in-memory signing capability")
	}
	t.Log("L3_MISSING_SOURCE_KEY_REFUSES_RESTART_CACHED_KEY_STILL_CAPABLE PASS")

	native := func(input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", "-u", "postgres", container}, args...)...)
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("fixture native %s failed: %v", args[0], err)
		}
		return out
	}
	dump := native(nil, "pg_dump", "-U", "postgres", "-d", src, "-Fc", "--no-owner", "--no-acl")
	native(dump, "pg_restore", "-U", "postgres", "-d", dst, "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl")
	readPlan(target, cents)
	assertFenced()
	if stop, err := target.pg.attachDeployment(ctx, "test"); err == nil {
		stop()
		t.Fatal("unrebound restore accepted runtime")
	}
	// Existing disaster recovery, not experimental scope-preserving rebind.
	if err := target.pg.offlineSecurity(ctx, dst, ""); err != nil {
		t.Fatal("target security recovery", err)
	}
	t.Setenv("CHEZHI_SIGNING_KEY_FILE", targetKey)
	targetSigner, err := target.pg.configureSigner(ctx)
	if err != nil || targetSigner == nil || targetSigner.policy.scope == original.scope ||
		!bytes.Equal(targetSigner.policy.public, pub) {
		t.Fatal("target signer custody and disaster recovery scope", err)
	}
	_, targetRuntimeDSN := createRuntime(target, dstDSN)
	writer, err := openPostgres(ctx, targetRuntimeDSN)
	if err != nil {
		t.Fatal("target runtime login", err)
	}
	defer writer.db.Close()
	if _, err := writer.db.ExecContext(ctx, "UPDATE chezhi_plans SET cents=cents+2 WHERE days=$1", days); err != nil {
		t.Fatal("target independent role write", err)
	}
	readPlan(target, cents+2)
	assertFenced()
	current, err := readSigningPolicy(ctx, source.pg.db)
	if err != nil || current == nil || current.scope != original.scope || !bytes.Equal(current.public, pub) {
		t.Fatal("source signing policy changed", err)
	}
	t.Log("L3_RUNTIME_ROLE_NOLOGIN_DRAIN_ROLLBACK_AND_RECONNECT_DENIED PASS")
	t.Log("L3_FINAL_DUMP_INDEPENDENT_TARGET_WRITE_SOURCE_UNCHANGED PASS; cross-host and key custody HOLD")
}
