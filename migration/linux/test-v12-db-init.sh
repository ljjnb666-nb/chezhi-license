#!/usr/bin/env bash
# Fixed database step adapter for the GitHub-hosted synthetic fixture only.
set -euo pipefail
umask 077
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
test "$#" = 5
root="$1"; prefix="$2"; action="$3"; step="$4"; public="$5"
test "$prefix" = "chezhi-l2-real-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
[[ "$root" = "$RUNNER_TEMP"/chezhi-l2-real.* && "$public" =~ ^[0-9a-f]{64}$ ]]
test "$(realpath "$root")" = "$root"
test "$(stat -c '%a:%u' "$root")" = "700:$(id -u)"
sql() {
    docker exec -i "$prefix-pg" sh -ec '
      export PGPASSWORD="$(cat /run/pg-password)"
      export FIXTURE_RUNTIME="$(cat /run/runtime-password)"
      exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi -v ON_ERROR_STOP=1 "$@"
    ' sh "$@"
}
common=(--network "container:$prefix-pg" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 192m --pids-limit 64)
recovery_mode=
recovery_active=
migrate() {
    docker run --rm "${common[@]}" \
      --mount "type=bind,src=$root/setup,dst=/setup,readonly" \
      --mount "type=bind,src=$root/runtime,dst=/runtime" \
      --env CHEZHI_DATABASE_URL_FILE=/setup/migration-url \
      --env CHEZHI_OWNER_PASSWORD_FILE=/setup/owner-password \
      --env CHEZHI_MODE=server \
      --env CHEZHI_CARD_RECOVERY="$recovery_mode" \
      --env CHEZHI_CARD_RECOVERY_ACTIVE_FILE="$recovery_active" \
      chezhi-l2-origin:ci "$@"
}

# All commands below run before any origin or gateway exists.
test -z "$(docker ps -aq --filter "name=^/$prefix-origin$")"
test -z "$(docker ps -aq --filter "name=^/$prefix-gateway$")"
test -z "$(docker ps -aq --filter "label=com.docker.compose.project=$prefix")"
test "$(sql -Atq -c "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()")" = 0
case "$action:$step" in
    observe:physical)
        sql -Atq -c "SELECT system_identifier::text || ':' || (SELECT oid FROM pg_database WHERE datname=current_database())::text FROM pg_control_system()"
        ;;
    apply:verify_empty_schema|apply:verify_database) ;;
    observe:verify_empty_schema)
        test "$(sql -Atq -c "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname='public') AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname='chezhi_runtime')")" = t
        echo verified
        ;;
    apply:create_runtime_role)
        docker exec -i "$prefix-pg" sh -ec '
          export PGPASSWORD="$(cat /run/cluster-admin-password)"
          export FIXTURE_RUNTIME="$(cat /run/runtime-password)"
          exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_cluster_admin -d chezhi -v ON_ERROR_STOP=1
        ' <<'SQL'
\getenv runtime_password FIXTURE_RUNTIME
BEGIN;
SET password_encryption = 'scram-sha-256';
CREATE ROLE chezhi_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'runtime_password';
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO chezhi_runtime;
-- V12 validates actual runtime grants using SET LOCAL ROLE inside its migration.
-- Grant only that direction, with neither automatic inheritance nor delegation.
GRANT chezhi_runtime TO chezhi_migrator WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
ALTER ROLE chezhi_cluster_admin NOLOGIN;
COMMIT;
SQL
        ;;
    observe:create_runtime_role)
        test "$(sql -Atq -c "SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles WHERE rolname='chezhi_runtime'")" = t
        test "$(sql -Atq -c "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='chezhi_cluster_admin'")" = t
        test "$(sql -Atq -c "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='chezhi_migrator'")" = t
        # Exactly one direct membership is allowed, for explicit SET ROLE only.
        test "$(sql -Atq -c "SELECT count(*)=1 AND COALESCE(bool_and(r.rolname='chezhi_runtime' AND NOT m.admin_option AND NOT m.inherit_option AND m.set_option),false) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname='chezhi_migrator'")" = t
        test "$(sql -Atq -c "SELECT NOT EXISTS(SELECT FROM pg_auth_members m JOIN pg_roles u ON u.oid=m.member WHERE u.rolname='chezhi_runtime') AND NOT pg_has_role('chezhi_migrator','chezhi_runtime','USAGE') AND pg_has_role('chezhi_migrator','chezhi_runtime','SET') AND NOT pg_has_role('chezhi_runtime','chezhi_migrator','SET')")" = t
        test "$(sql -Atq -c 'BEGIN; SET LOCAL ROLE chezhi_runtime; SELECT current_user; ROLLBACK;')" = chezhi_runtime
        test "$(sql -Atq -c 'SELECT current_user')" = chezhi_migrator
        test "$(sql -Atq -c "SELECT pg_get_userbyid(datdba)='chezhi_migrator' FROM pg_database WHERE datname=current_database()")" = t
        # Use the generated runtime credential over TCP, not local trust.
        docker exec "$prefix-pg" sh -ec 'export PGPASSWORD="$(cat /run/runtime-password)"; exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_runtime -d chezhi -Atqc "SELECT current_user"' | grep -Fxq chezhi_runtime
        # Verify administrative login is denied and neither service account has role creation rights.
        if docker exec "$prefix-pg" sh -ec 'export PGPASSWORD="$(cat /run/cluster-admin-password)"; exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_cluster_admin -d chezhi -Atqc "SELECT 1"' >/dev/null 2>&1; then exit 1; fi
        echo verified
        ;;
    apply:initialize_schema)
        docker run --rm "${common[@]}" \
            --mount "type=bind,src=$root/setup,dst=/setup,readonly" \
            --env CHEZHI_DATABASE_URL_FILE=/setup/migration-url chezhi-l2-origin:ci db-init
        ;;
    observe:initialize_schema)
        test "$(sql -Atq -c 'SELECT max(version) FROM public.chezhi_schema')" = 11
        echo verified
        ;;
    apply:grant_runtime)
        sql < migration/postgres_runtime_grants.sql
        ;;
    observe:grant_runtime)
        test "$(sql -Atq -c "SELECT has_table_privilege('chezhi_runtime','public.chezhi_cards','SELECT') AND has_table_privilege('chezhi_runtime','public.chezhi_signing_policy','SELECT') AND NOT has_table_privilege('chezhi_runtime','public.chezhi_signing_policy','UPDATE')")" = t
        echo verified
        ;;
    apply:configure_mode)
        migrate db-set-mode chezhi server
        ;;
    observe:configure_mode)
        test "$(sql -Atq -c "SELECT mode='server' AND database_name=current_database() AND database_oid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND cluster_id=(SELECT system_identifier FROM pg_control_system()) FROM public.chezhi_deployment WHERE singleton")" = t
        echo verified
        ;;
    apply:initialize_owner)
        migrate db-owner-init
        ;;
    observe:initialize_owner)
        test "$(sql -Atq -c 'SELECT count(*) FROM public.chezhi_owner')" = 1
        echo verified
        ;;
    apply:register_signer)
        migrate db-set-signing-key chezhi none "$public"
        ;;
    observe:register_signer)
        test "$(sql -Atq -c "SELECT public_key FROM public.chezhi_signing_policy WHERE singleton")" = "$public"
        test "$(sql -Atq -c "SELECT count(*) FROM public.chezhi_signing_history WHERE action='initialize'")" = 1
        test "$(sql -Atq -c 'SELECT count(*) FROM public.chezhi_signing_history')" = 1
        sql -Atq -c "SELECT deployment FROM public.chezhi_signing_policy WHERE singleton"
        ;;
    apply:migrate_recovery)
        recovery_mode=production
        recovery_active=/runtime/recovery/active
        migrate db-card-recovery-status chezhi chezhi_runtime | grep -F V11_UNMIGRATED
        migrate db-card-recovery-migrate chezhi chezhi_runtime
        ;;
    observe:migrate_recovery|observe:verify_database)
        recovery_mode=production
        recovery_active=/runtime/recovery/active
        migrate db-card-recovery-status chezhi chezhi_runtime | grep -Fq V12_REGISTERED
        migrate db-check --migrator >/dev/null
        sql -Atq -c "$(PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/database_identity.py query)" |
            PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/database_identity.py digest-with-public "$public"
        ;;
    *) exit 1 ;;
esac
