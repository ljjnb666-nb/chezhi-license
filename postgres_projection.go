package main

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"sync/atomic"

	"github.com/lib/pq"
)

//go:embed migration/m12-projection/schema.sql
var projectionSchema string

//go:embed migration/m12-projection/rebuild.sql
var projectionRebuild string

//go:embed migration/m12-projection/overview.sql
var projectionOverview string

//go:embed migration/m12-projection/orders.sql
var projectionOrders string

var errProjection = errors.New("PostgreSQL dashboard projection is unavailable or out of sync")

type dashboardProjection struct {
	healthy atomic.Bool
}

const projectionCatalog = `WITH source AS (
    SELECT c.oid,c.relowner FROM pg_class c WHERE c.oid=to_regclass('public.chezhi_cards')
), expected(name,event,old_alias,new_alias) AS (VALUES
    ('chezhi_perf_projection_insert',4,NULL,'new_rows'),
    ('chezhi_perf_projection_update',16,'old_rows','new_rows'),
    ('chezhi_perf_projection_delete',8,'old_rows',NULL)
)
SELECT EXISTS (SELECT FROM source)
    AND NOT EXISTS (
        SELECT FROM expected e CROSS JOIN source s
        WHERE NOT EXISTS (SELECT FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
            WHERE t.tgrelid=s.oid AND t.tgname=e.name AND t.tgtype=e.event
            AND (t.tgenabled='O' OR ($1 AND t.tgenabled='D')) AND NOT t.tgisinternal
            AND t.tgoldtable IS NOT DISTINCT FROM e.old_alias
            AND t.tgnewtable IS NOT DISTINCT FROM e.new_alias
            AND t.tgfoid=to_regprocedure('chezhi_perf_projection.maintain()')
            AND f.proowner=s.relowner AND f.prosecdef)
    )
    AND (SELECT count(*)=2 FROM pg_class c CROSS JOIN source s
        WHERE c.oid IN (to_regclass('chezhi_perf_projection.quantities'),to_regclass('chezhi_perf_projection.status'))
        AND c.relowner=s.relowner AND c.relkind='r' AND c.relpersistence='p')
    AND EXISTS (SELECT FROM pg_proc f CROSS JOIN source s
        WHERE f.oid=to_regprocedure('chezhi_perf_projection.matches_source()')
        AND f.proowner=s.relowner AND f.prosecdef)
    AND EXISTS (SELECT FROM pg_index i CROSS JOIN source s
        WHERE i.indexrelid=to_regclass('public.chezhi_perf_expiry_boundary')
        AND i.indrelid=s.oid AND i.indisvalid AND i.indisready)`

func checkProjectionCatalog(ctx context.Context, tx *sql.Tx, allowDisabled bool) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, projectionCatalog, allowDisabled).Scan(&ok); err != nil || !ok {
		return errProjection
	}
	return nil
}

func checkProjection(ctx context.Context, tx *sql.Tx, runtime bool) error {
	if err := checkProjectionCatalog(ctx, tx, false); err != nil {
		return err
	}
	var ok bool
	if runtime {
		if err := tx.QueryRowContext(ctx, `SELECT
            has_schema_privilege('chezhi_perf_projection','USAGE')
            AND NOT has_schema_privilege('chezhi_perf_projection','CREATE')
            AND has_table_privilege('chezhi_perf_projection.quantities','SELECT')
            AND has_table_privilege('chezhi_perf_projection.status','SELECT')
            AND NOT has_any_column_privilege('chezhi_perf_projection.quantities','INSERT,UPDATE,REFERENCES')
            AND NOT has_any_column_privilege('chezhi_perf_projection.status','INSERT,UPDATE,REFERENCES')
            AND NOT has_table_privilege('chezhi_perf_projection.quantities','DELETE,TRUNCATE,TRIGGER')
            AND NOT has_table_privilege('chezhi_perf_projection.status','DELETE,TRUNCATE,TRIGGER')
            AND NOT has_function_privilege('chezhi_perf_projection.maintain()','EXECUTE')`).Scan(&ok); err != nil || !ok {
			return errProjection
		}
	}
	if err := tx.QueryRowContext(ctx, "SELECT chezhi_perf_projection.matches_source()").Scan(&ok); err != nil || !ok {
		return errProjection
	}
	return nil
}

func (p *postgresStore) verifyProjection(ctx context.Context) error {
	return p.transaction(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead},
		func(ctx context.Context, tx *sql.Tx) error { return checkProjection(ctx, tx, true) })
}

func (p *postgresStore) refreshProjection(ctx context.Context) error {
	err := p.verifyProjection(ctx)
	p.projection.healthy.Store(err == nil)
	return err
}

func (p *postgresStore) maintainProjection(ctx context.Context, database, runtime, command string) error {
	return p.transaction(ctx, &sql.TxOptions{}, func(ctx context.Context, tx *sql.Tx) error {
		var ok bool
		if err := tx.QueryRowContext(ctx, "SELECT current_database()=$1", database).Scan(&ok); err != nil || !ok {
			return errors.New("confirmation does not match connected database name")
		}
		if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", deploymentLock).Scan(&ok); err != nil || !ok {
			return errors.New("PostgreSQL projection maintenance requires every server instance to stop")
		}
		if err := verifyMigratorRole(ctx, tx); err != nil {
			return err
		}
		_, matches, err := deploymentState(ctx, tx)
		if err != nil || !matches {
			return errDeployment
		}
		if runtime == "" {
			return errors.New("explicit PostgreSQL runtime role required")
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_roles r
            WHERE r.rolname=$1 AND r.rolname<>current_user AND r.rolcanlogin
            AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
            AND NOT has_schema_privilege(r.oid,'public','CREATE')
            AND NOT has_database_privilege(r.oid,current_database(),'CREATE')
            AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member=r.oid))`, runtime).Scan(&ok); err != nil || !ok {
			return errors.New("projection requires a restricted PostgreSQL runtime role")
		}
		if command == "db-projection-install" {
			if err := dbExec(ctx, tx, projectionSchema); err != nil {
				return errors.New("cannot install PostgreSQL projection into the existing database")
			}
		} else {
			if err := checkProjectionCatalog(ctx, tx, true); err != nil {
				return err
			}
			const insert = "TRIGGER chezhi_perf_projection_insert"
			const update = "TRIGGER chezhi_perf_projection_update"
			const remove = "TRIGGER chezhi_perf_projection_delete"
			const alter = "ALTER TABLE public.chezhi_cards "
			if command == "db-projection-disable" {
				return dbExec(ctx, tx, alter+"DISABLE "+insert+", DISABLE "+update+", DISABLE "+remove)
			}
			if err := dbExec(ctx, tx, projectionRebuild); err != nil {
				return errProjection
			}
			if err := dbExec(ctx, tx, alter+"ENABLE "+insert+", ENABLE "+update+", ENABLE "+remove); err != nil {
				return errProjection
			}
		}
		role := pq.QuoteIdentifier(runtime)
		if err := dbExec(ctx, tx, `REVOKE ALL ON SCHEMA chezhi_perf_projection FROM PUBLIC;
            REVOKE ALL ON ALL TABLES IN SCHEMA chezhi_perf_projection FROM PUBLIC;
            REVOKE ALL ON ALL FUNCTIONS IN SCHEMA chezhi_perf_projection FROM PUBLIC;
            GRANT USAGE ON SCHEMA chezhi_perf_projection TO `+role+
			"; GRANT SELECT ON chezhi_perf_projection.quantities,chezhi_perf_projection.status TO "+role+
			"; GRANT EXECUTE ON FUNCTION chezhi_perf_projection.matches_source() TO "+role); err != nil {
			return errProjection
		}
		return checkProjection(ctx, tx, false)
	})
}
