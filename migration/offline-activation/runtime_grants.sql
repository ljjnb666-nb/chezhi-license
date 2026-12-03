-- M12.3 candidate: run only as the schema owner in an isolated rehearsal.
-- Does not enable HTTP issuance or change the database's deployment mode.
-- Apply ledger.sql separately before this script; do not run against live data
-- until the full catalog, recovery and deployment gates are approved.
BEGIN;
DO $$
DECLARE
    runtime_oid oid;
    schema_owner oid;
    table_owner oid;
    ledger_oid oid;
BEGIN
    SELECT oid INTO runtime_oid FROM pg_roles
      WHERE rolname = 'chezhi_runtime' AND rolcanlogin AND NOT rolsuper
        AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls;
    IF runtime_oid IS NULL OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = runtime_oid)
       OR has_database_privilege(runtime_oid, current_database(), 'CREATE') THEN
        RAISE EXCEPTION 'offline ledger requires a restricted runtime login';
    END IF;
    SELECT n.nspowner, c.relowner, c.oid INTO schema_owner, table_owner, ledger_oid
      FROM pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid
      WHERE n.nspname = 'chezhi_offline_activation' AND c.relname = 'issuance'
        AND c.relkind = 'r' AND c.relpersistence = 'p';
    IF ledger_oid IS NULL OR schema_owner <> table_owner
       OR pg_has_role(runtime_oid, schema_owner, 'MEMBER')
       OR pg_has_role(runtime_oid, table_owner, 'MEMBER') THEN
        RAISE EXCEPTION 'offline ledger ownership fence failed';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_namespace n, LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
        WHERE n.nspname = 'chezhi_offline_activation' AND a.grantee = 0
    ) OR EXISTS (
        SELECT 1 FROM pg_class c, LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        WHERE c.oid = ledger_oid AND a.grantee = 0
    ) OR EXISTS (
        SELECT 1 FROM pg_attribute c, LATERAL aclexplode(c.attacl) a
        WHERE c.attrelid = ledger_oid AND c.attnum > 0 AND NOT c.attisdropped AND a.grantee = 0
    ) OR has_schema_privilege(runtime_oid, 'chezhi_offline_activation', 'CREATE')
       OR has_table_privilege(runtime_oid, ledger_oid, 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       OR has_any_column_privilege(runtime_oid, ledger_oid, 'UPDATE,REFERENCES')
       OR has_table_privilege(runtime_oid, ledger_oid, 'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
       OR has_any_column_privilege(runtime_oid, ledger_oid, 'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
       OR has_schema_privilege(runtime_oid, 'chezhi_offline_activation', 'USAGE WITH GRANT OPTION') THEN
        RAISE EXCEPTION 'offline ledger runtime has excessive effective privileges';
    END IF;
END $$;
GRANT USAGE ON SCHEMA chezhi_offline_activation TO chezhi_runtime;
GRANT SELECT, INSERT ON TABLE chezhi_offline_activation.issuance TO chezhi_runtime;
DO $$
BEGIN
    IF NOT has_schema_privilege('chezhi_runtime', 'chezhi_offline_activation', 'USAGE')
       OR NOT has_table_privilege('chezhi_runtime', 'chezhi_offline_activation.issuance', 'SELECT')
       OR NOT has_table_privilege('chezhi_runtime', 'chezhi_offline_activation.issuance', 'INSERT') THEN
        RAISE EXCEPTION 'offline ledger runtime grants incomplete';
    END IF;
END $$;
COMMIT;
