package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"
)

func TestPostgresLeaseHistoryUsesCardAndLedgerTimeBases(t *testing.T) {
	s, _ := postgresFixture(t)
	pgInitialize(t, s)
	ctx := context.Background()
	var name string
	if err := s.pg.db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.pg.setSigningPolicy(ctx, name, "none", hex.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
	policy, err := readSigningPolicy(ctx, s.pg.db)
	if err != nil || policy == nil {
		t.Fatalf("signing policy: %v", err)
	}
	deployment := hex.EncodeToString(policy.scope.Deployment[:])
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now.AddDate(0, 0, -2) }
	tests := []struct {
		order       string
		days        int
		leaseExpiry time.Time
		state       string
	}{
		{"expired-card", 1, now.Add(-time.Hour), "卡密已过期"},
		{"expired-lease", 7, now.Add(-time.Hour), "租约已到期"},
		{"permanent-card", 0, now.Add(time.Hour), "账本期限内，未确认客户端状态"},
	}
	for i, test := range tests {
		if _, err := s.issue(test.days, 1, 0, "test", test.order); err != nil {
			t.Fatal(err)
		}
		pgExec(t, s, `UPDATE chezhi_cards SET activated=created, device=repeat('a',64),
				expires=CASE WHEN days=0 THEN NULL ELSE created+days*86400 END WHERE ref=$1`, test.order)
		pgExec(t, s, `INSERT INTO chezhi_offline_activation.issuance
			(deployment,nonce,request_sha256,card_id,device,revision,issued_at,expires_at,grant_sha256,actor)
			SELECT $1,lpad(to_hex($2::int),64,'0'),repeat('b',64),id,device,auth_epoch,$3,$4,repeat('c',64),'automatic'
			FROM chezhi_cards WHERE ref=$5`, deployment, i+1, now.AddDate(0, 0, -2).Unix(), test.leaseExpiry.Unix(), test.order)
	}
	for _, actor := range []string{"", "automatic"} {
		history, err := s.pg.readLeaseHistoryPage(ctx, deployment, actor, 1)
		if err != nil || len(history.Rows) != len(tests) {
			t.Fatalf("history for %q: %d rows, %v", actor, len(history.Rows), err)
		}
		byOrder := make(map[string]string, len(history.Rows))
		for _, row := range history.Rows {
			byOrder[row.Order] = row.State
		}
		for _, test := range tests {
			if got := byOrder[test.order]; got != test.state {
				t.Errorf("%s, filter %q: got %q, want %q", test.order, actor, got, test.state)
			}
		}
	}
}
