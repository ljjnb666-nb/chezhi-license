#!/usr/bin/env bash
# Fixed CI-only cluster actions; callers use the transaction controller.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
test "$#" = 4
root="$1"; prefix="$2"; image="$3"; step="$4"
test "$prefix" = "chezhi-l2-real-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
[[ "$root" = "$RUNNER_TEMP"/chezhi-l2-real.* && "$image" =~ ^(docker\.io/library/)?postgres@sha256:[0-9a-f]{64}$ ]]
test "$(realpath "$root")" = "$root"
test "$(stat -c '%a:%u' "$root")" = "700:$(id -u)"
case "$step" in
    boot_cluster)
docker run -d --name "$prefix-pg" --network "$prefix-net" --memory 384m --pids-limit 128 \
    --mount "type=volume,src=$prefix-data,dst=/var/lib/postgresql" \
    --env POSTGRES_USER=chezhi_cluster_admin --env POSTGRES_DB=chezhi \
    --env POSTGRES_PASSWORD_FILE=/run/cluster-admin-password --env PGPORT=55439 \
    --mount "type=bind,src=$root/cluster-admin-password,dst=/run/cluster-admin-password,readonly" \
    --mount "type=bind,src=$root/pg-password,dst=/run/pg-password,readonly" \
    --mount "type=bind,src=$root/runtime-password,dst=/run/runtime-password,readonly" \
    "$image" -c listen_addresses=127.0.0.1 -c port=55439 -c shared_buffers=64MB -c max_connections=20 >/dev/null
for i in $(seq 1 60); do
    if docker exec "$prefix-pg" pg_isready -h 127.0.0.1 -p 55439 -U chezhi_cluster_admin -d chezhi >/dev/null; then break; fi
    sleep 1
done
docker exec "$prefix-pg" pg_isready -h 127.0.0.1 -p 55439 -U chezhi_cluster_admin -d chezhi >/dev/null
        ;;
    provision_migrator)
# Provision only the database owner; the later journal creates the runtime role.
# The separate cluster administrator is disabled after the role-creation transaction.
docker exec -i "$prefix-pg" sh -ec '
    export PGPASSWORD="$(cat /run/cluster-admin-password)"
    export MIGRATOR_PASSWORD="$(cat /run/pg-password)"
    exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_cluster_admin -d chezhi -v ON_ERROR_STOP=1
' <<'SQL'
\getenv migrator_password MIGRATOR_PASSWORD
BEGIN;
SET password_encryption = 'scram-sha-256';
CREATE ROLE chezhi_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
ALTER DATABASE chezhi OWNER TO chezhi_migrator;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO chezhi_migrator;
COMMIT;
SQL
        ;;
    *) exit 1 ;;
esac
