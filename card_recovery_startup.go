package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"chezhi.local/licenseprototype/internal/proof"
)

// Only exact, separately configured deployment/feature mode pairs are valid.
func validCardRecoveryMode(mode, feature string) bool {
	return mode=="test" && feature=="development" || mode=="server" && feature=="production"
}

func validateCardRecoveryConfig(c serverConfig, mode string) error {
	if c.cardRecoveryMode == "" && c.cardRecoveryActive == "" && len(c.cardRecoveryRetained) == 0 {
		return nil
	}
	if !validCardRecoveryMode(mode,c.cardRecoveryMode) || !c.secure ||
		c.cardRecoveryActive == "" || len(c.cardRecoveryRetained) > 15 {
		return errors.New("card recovery requires explicit matching HTTPS deployment configuration")
	}
	for _, path := range c.cardRecoveryRetained {
		if path == "" {
			return errors.New("invalid retained card recovery key configuration")
		}
	}
	return nil
}

// Check effective privileges, including column grants and PUBLIC access.
// No runtime mutation of policy, encrypted records or audit is allowed.
func verifyCardRecoveryRuntime(ctx context.Context,tx *sql.Tx) error {
	var ok bool
	err:=tx.QueryRowContext(ctx,`WITH expected(rel,readable,insertable) AS
		(VALUES ('policy',true,false),('sealed',true,true),('expected',true,true),('reveal_audit',false,true))
		SELECT has_schema_privilege('chezhi_card_recovery','USAGE')
		AND NOT has_schema_privilege('chezhi_card_recovery','CREATE,USAGE WITH GRANT OPTION')
		AND NOT EXISTS(SELECT FROM pg_namespace n,LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE n.nspname='chezhi_card_recovery' AND a.grantee=0)
		AND NOT EXISTS(SELECT FROM pg_namespace n WHERE n.nspname='chezhi_card_recovery' AND pg_has_role(current_user,n.nspowner,'USAGE'))
		AND NOT EXISTS(SELECT FROM expected e LEFT JOIN pg_namespace n ON n.nspname='chezhi_card_recovery'
			LEFT JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=e.rel
			WHERE c.oid IS NULL OR c.relkind<>'r' OR c.relpersistence<>'p' OR c.relrowsecurity OR c.relforcerowsecurity
			OR pg_has_role(current_user,c.relowner,'USAGE')
			OR has_table_privilege(c.oid,'SELECT')<>e.readable OR has_table_privilege(c.oid,'INSERT')<>e.insertable
			OR has_table_privilege(c.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
			OR has_any_column_privilege(c.oid,'UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
			OR EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
				AND (has_column_privilege(c.oid,a.attname,'SELECT')<>e.readable OR has_column_privilege(c.oid,a.attname,'INSERT')<>e.insertable))
			OR EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee=0)
			OR EXISTS(SELECT FROM pg_attribute att,LATERAL aclexplode(att.attacl) a WHERE att.attrelid=c.oid AND att.attnum>0 AND NOT att.attisdropped AND a.grantee=0))`).Scan(&ok)
	if err!=nil || !ok { return errors.New("card recovery runtime privileges do not match candidate grants") }
	return nil
}

// Only called before serving. A failed configuration leaves no adapter and
// no listener. Registered schema with no explicit feature config is fatal.
func (p *postgresStore) configureCardRecovery(ctx context.Context,c serverConfig) error {
	mode:="server"
	if c.demo { mode="test" }
	if err:=validateCardRecoveryConfig(c,mode);err!=nil {return err}
	var present bool
	if err:=p.db.QueryRowContext(ctx,`SELECT to_regnamespace('chezhi_card_recovery') IS NOT NULL`).Scan(&present);err!=nil {return errDatabase}
	if !present && c.cardRecoveryMode=="" { return nil }
	if !present || c.cardRecoveryMode=="" {return errors.New("card recovery schema and configuration must be enabled together")}
	binding,matched,err:=deploymentState(ctx,p.db)
	if err!=nil || !matched || binding.mode!=mode || p.deployment==nil || p.deployment.binding.mode!=mode {
		return errors.New("card recovery requires a matching database lease")
	}
	ring,err:=loadCardRecoveryKeyRing(c.cardRecoveryActive,c.cardRecoveryRetained...)
	if err!=nil {return errors.New("card recovery key configuration invalid")}
	adapter:=&cardRecoveryStore{vault:ring}
	check,cancel:=context.WithTimeout(ctx,2*time.Minute)
	defer cancel()
	err=p.runTransaction(check,&sql.TxOptions{ReadOnly:true,Isolation:sql.LevelRepeatableRead},func(ctx context.Context,tx *sql.Tx)error{
		// Production never accepts an unregistered rehearsal schema.
		if mode=="server" {
			version,err:=schemaVersion(ctx,tx)
			if err!=nil || version!=cardRecoveryMigrationVersion {return errDatabase}
		}
		if err:=verifyCardRecoveryCatalog(ctx,tx);err!=nil{return err}
		if err:=verifyCardRecoveryRuntime(ctx,tx);err!=nil{return err}
		var namespace []byte
		if err:=tx.QueryRowContext(ctx,`SELECT namespace FROM chezhi_card_recovery.policy WHERE singleton`).Scan(&namespace);err!=nil||len(namespace)!=len(adapter.namespace){return errDatabase}
		copy(adapter.namespace[:],namespace)
		if adapter.namespace==(proof.Digest{}){return errDatabase}
		if err:=adapter.checkPolicy(ctx,tx);err!=nil{return err}
		if err:=verifyCardRecoveryCompleteness(ctx,tx);err!=nil{return err}
		// Authenticate every existing row in the isolated startup rehearsal.
		// This also detects missing retained keys, substitutions and corruption.
		rows,err:=tx.QueryContext(ctx,`SELECT c.id,c.hash,r.namespace,r.key_id,r.nonce,r.ciphertext
			FROM chezhi_card_recovery.sealed r JOIN public.chezhi_cards c ON c.id=r.card_id`)
		if err!=nil{return errDatabase}
		defer rows.Close()
		for rows.Next(){
			var id,hash string
			var ns,kid,nonce,ciphertext []byte
			if err:=rows.Scan(&id,&hash,&ns,&kid,&nonce,&ciphertext);err!=nil||!bytes.Equal(ns,namespace)||len(kid)!=16||len(nonce)!=12||len(ciphertext)!=45{return errDatabase}
			if err:=adapter.authenticateRecord(id,hash,kid,nonce,ciphertext);err!=nil{return err}
		}
		if rows.Err()!=nil{return errDatabase}
		return nil
	})
	if err!=nil{return err}
	p.cardVault=adapter
	return nil
}
