package main

import (
	"context"
	"database/sql"
	"errors"
)

// Verify the V12 candidate's structure independently of the runtime grants.
// Use column metadata for NOT NULL (also works on PostgreSQL 18, which
// exposes those constraints separately), and reject unexpected user triggers.
func verifyCardRecoveryCatalog(ctx context.Context, tx *sql.Tx) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `WITH expected_tables(name) AS (
		VALUES ('policy'),('sealed'),('reveal_audit'),('expected')
	), tables AS (
		SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='chezhi_card_recovery' AND c.relkind NOT IN ('i','I')
	), expected_columns(rel,name,typ,default_expr) AS (
		VALUES ('policy','singleton','boolean',NULL::text),
		('policy','namespace','bytea',NULL),('policy','active_key_id','bytea',NULL),
		('sealed','card_id','text',NULL),('sealed','namespace','bytea',NULL),
		('sealed','key_id','bytea',NULL),('sealed','nonce','bytea',NULL),
		('sealed','ciphertext','bytea',NULL),
		('expected','card_id','text',NULL),
		('reveal_audit','event_id','bytea',NULL),('reveal_audit','card_id','text',NULL),
		('reveal_audit','actor','text',NULL),('reveal_audit','occurred_at','timestamp with time zone','clock_timestamp()')
	), columns AS (
		SELECT t.relname::text AS rel,a.attname::text AS name,
		format_type(a.atttypid,a.atttypmod) AS typ,pg_get_expr(d.adbin,d.adrelid) AS default_expr,
		a.attnotnull,a.attidentity,a.attgenerated
		FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid
		LEFT JOIN pg_attrdef d ON d.adrelid=t.oid AND d.adnum=a.attnum
		WHERE a.attnum>0 AND NOT a.attisdropped
	), expected_constraints(rel,name,kind,definition) AS (
		VALUES ('policy','policy_pkey','p','PRIMARY KEY (singleton)'),
		('policy','policy_singleton_check','c','CHECK (singleton)'),
		('policy','policy_namespace_key','u','UNIQUE (namespace)'),
		('policy','policy_namespace_check','c','CHECK (((octet_length(namespace) = 32) AND (namespace <> decode(repeat(''00''::text, 32), ''hex''::text))))'),
		('policy','policy_active_key_id_check','c','CHECK ((octet_length(active_key_id) = 16))'),
		('sealed','sealed_pkey','p','PRIMARY KEY (card_id)'),
		('sealed','sealed_card_id_fkey','f','FOREIGN KEY (card_id) REFERENCES chezhi_cards(id)'),
		('sealed','sealed_namespace_fkey','f','FOREIGN KEY (namespace) REFERENCES chezhi_card_recovery.policy(namespace)'),
		('sealed','sealed_key_id_check','c','CHECK ((octet_length(key_id) = 16))'),
		('sealed','sealed_nonce_check','c','CHECK ((octet_length(nonce) = 12))'),
		('sealed','sealed_ciphertext_check','c','CHECK ((octet_length(ciphertext) = 45))'),
		('sealed','sealed_key_id_nonce_key','u','UNIQUE (key_id, nonce)'),
		('expected','expected_pkey','p','PRIMARY KEY (card_id)'),
		('expected','expected_card_id_fkey','f','FOREIGN KEY (card_id) REFERENCES chezhi_cards(id)'),
		('reveal_audit','reveal_audit_pkey','p','PRIMARY KEY (event_id)'),
		('reveal_audit','reveal_audit_event_id_check','c','CHECK ((octet_length(event_id) = 16))'),
		('reveal_audit','reveal_audit_card_id_fkey','f','FOREIGN KEY (card_id) REFERENCES chezhi_cards(id)'),
		('reveal_audit','reveal_audit_actor_check','c','CHECK ((actor = ''admin''::text))'),
		('reveal_audit','reveal_audit_occurred_at_check','c','CHECK (isfinite(occurred_at))')
	), constraints AS (
		SELECT t.relname::text AS rel,c.conname::text AS name,c.contype::text AS kind,
		pg_get_constraintdef(c.oid) AS definition,c.convalidated,c.condeferrable
		FROM tables t JOIN pg_constraint c ON c.conrelid=t.oid WHERE c.contype<>'n'
	)
	SELECT (SELECT count(*) FROM tables)=4
	AND NOT EXISTS (SELECT FROM expected_tables e LEFT JOIN tables t ON t.relname=e.name
		WHERE t.oid IS NULL OR t.relkind<>'r' OR t.relpersistence<>'p' OR t.relrowsecurity OR t.relforcerowsecurity)
	AND (SELECT count(*) FROM columns)=(SELECT count(*) FROM expected_columns)
	AND NOT EXISTS (SELECT FROM expected_columns e LEFT JOIN columns c USING(rel,name)
		WHERE c.name IS NULL OR c.typ<>e.typ OR c.default_expr IS DISTINCT FROM e.default_expr
		OR NOT c.attnotnull OR c.attidentity<>'' OR c.attgenerated<>'')
	AND (SELECT count(*) FROM constraints)=(SELECT count(*) FROM expected_constraints)
	AND NOT EXISTS (SELECT FROM expected_constraints e LEFT JOIN constraints c USING(rel,name)
		WHERE c.name IS NULL OR c.kind<>e.kind OR c.definition<>e.definition OR NOT c.convalidated OR c.condeferrable)
	AND NOT EXISTS (SELECT FROM tables t JOIN pg_trigger g ON g.tgrelid=t.oid WHERE NOT g.tgisinternal)
	AND NOT EXISTS (SELECT FROM tables t JOIN pg_rewrite r ON r.ev_class=t.oid)
	AND (SELECT count(*) FROM tables t JOIN pg_index i ON i.indrelid=t.oid)=6
	AND NOT EXISTS (SELECT FROM tables t JOIN pg_index i ON i.indrelid=t.oid
		WHERE NOT i.indisvalid OR NOT i.indisready OR NOT i.indislive OR NOT i.indisunique
		OR i.indpred IS NOT NULL OR i.indexprs IS NOT NULL)
	`).Scan(&ok)
	if err != nil || !ok {
		return errors.New("card recovery catalog does not match V12 candidate")
	}
	return nil
}
