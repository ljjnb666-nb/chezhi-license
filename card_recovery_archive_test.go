package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/license"
	"chezhi.local/licenseprototype/internal/proof"
)

func TestPostgresCardRecoveryOfflineArchive(t *testing.T){
	s,_:=postgresFixture(t)
	pgInitialize(t,s)
	ctx:=context.Background()
	var name string
	if err:=s.pg.db.QueryRow("SELECT current_database()").Scan(&name);err!=nil{t.Fatal(err)}
	if err:=s.pg.offlineSecurity(ctx,name,"test");err!=nil{t.Fatal(err)}
	if _,err:=s.issue(30,1,0,"test","archive-legacy","admin");err!=nil{t.Fatal(err)}
	schema,err:=os.ReadFile("migration/card-reveal/schema-candidate.sql")
	if err!=nil{t.Fatal(err)}
	pgExec(t,s,string(schema))
	key:=bytes.Repeat([]byte{7},32)
	ring,err:=cardvault.NewKeyRing(key)
	if err!=nil{t.Fatal(err)}
	var ns proof.Digest
	ns[0]=1
	id,err:=ring.ActiveID()
	if err!=nil{t.Fatal(err)}
	pgExec(t,s,`INSERT INTO chezhi_card_recovery.policy VALUES(true,$1,$2)`,ns[:],id[:])
	s.pg.cardVault=&cardRecoveryStore{namespace:ns,vault:ring}
	keys,err:=s.issue(30,2,0,"test","archive-sealed","admin")
	if err!=nil||len(keys)!=2{t.Fatal("fixture issuance failed",err)}
	if out,err:=s.pg.exportCardRecovery(ctx,"wrong-db",ring);err==nil||out!=nil{t.Fatal("wrong database accepted")}
	release,err:=s.pg.attachDeployment(ctx,"test")
	if err!=nil{t.Fatal(err)}
	if out,err:=s.pg.exportCardRecovery(ctx,name,ring);err==nil||out!=nil{release();t.Fatal("online export accepted")}
	release()
	// Release leaves the stopped store fenced; reopen as an offline process.
	p:=&postgresStore{db:s.pg.db}
	wire,err:=p.exportCardRecovery(ctx,name,ring)
	if err!=nil||len(wire)==0||bytes.Contains(wire,[]byte(keys[0]))||bytes.Contains(wire,[]byte(keys[1])){t.Fatal("invalid archive",err)}
	if err:=p.restoreCardRecovery(ctx,name,ring,wire);err==nil{t.Fatal("nonempty vault overwritten")}
	// Simulate an ordinary restore containing identities but no ciphertext.
	pgExec(t,s,"DELETE FROM chezhi_card_recovery.sealed")
	count:=func(want int){
		t.Helper()
		var got int
		if err:=p.db.QueryRow("SELECT count(*) FROM chezhi_card_recovery.sealed").Scan(&got);err!=nil||got!=want{t.Fatal("unexpected sealed count",got,err)}
	}
	bad:=append([]byte(nil),wire...)
	bad[len(bad)-1]^=1
	if err:=p.restoreCardRecovery(ctx,name,ring,bad);err==nil{t.Fatal("tampered archive restored")}
	count(0)
	wrong,err:=cardvault.NewKeyRing(bytes.Repeat([]byte{9},32))
	if err!=nil{t.Fatal(err)}
	if err:=p.restoreCardRecovery(ctx,name,wrong,wire);err==nil{t.Fatal("wrong key restored")}
	count(0)
	// Change the inventory without changing the sealed data; archive must refuse.
	pgExec(t,s,`INSERT INTO chezhi_cards(id,hash,prefix,ref,created,days,device,revoked)
		SELECT repeat('f',24),repeat('f',64),'FFFFF',ref,created,days,'',false FROM chezhi_cards LIMIT 1`)
	if err:=p.restoreCardRecovery(ctx,name,ring,wire);err==nil{t.Fatal("mismatched inventory restored")}
	count(0)
	pgExec(t,s,`DELETE FROM chezhi_cards WHERE id=repeat('f',24)`)
	pgExec(t,s,`CREATE FUNCTION chezhi_card_recovery.reject_restore_second() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF (SELECT count(*) FROM chezhi_card_recovery.sealed)>0 THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER reject_restore_second BEFORE INSERT ON chezhi_card_recovery.sealed FOR EACH ROW EXECUTE FUNCTION chezhi_card_recovery.reject_restore_second()`)
	if err:=p.restoreCardRecovery(ctx,name,ring,wire);err==nil{t.Fatal("partial restore accepted")}
	count(0)
	pgExec(t,s,"DROP TRIGGER reject_restore_second ON chezhi_card_recovery.sealed")
	if err:=p.restoreCardRecovery(ctx,name,ring,wire);err!=nil{t.Fatal("restore failed",err)}
	count(2)
	for _,raw:=range keys{
		hash:=license.HashKey(raw)
		var kid,nonce,ciphertext []byte
		if err:=p.db.QueryRow(`SELECT key_id,nonce,ciphertext FROM chezhi_card_recovery.sealed WHERE card_id=$1`,hash[:24]).Scan(&kid,&nonce,&ciphertext);err!=nil{t.Fatal(err)}
		if err:=s.pg.cardVault.authenticateRecord(hash[:24],hash,kid,nonce,ciphertext);err!=nil{t.Fatal("restored record authentication failed")}
	}
	if err:=p.restoreCardRecovery(ctx,name,ring,wire);err==nil{t.Fatal("repeat restore accepted")}
	count(2)
}
