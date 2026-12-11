#!/usr/bin/env bash
# Disposable GitHub-hosted CI only. Never run this against a real deployment.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${COMPOSE_PROJECT_NAME:-}" = chezhi-l2-fixture
test "$CHEZHI_TEST_PASSWORD_FILE" = "$RUNNER_TEMP/chezhi-l2-fixture-password"
export CHEZHI_TEST_RUNTIME_PASSWORD_FILE="$RUNNER_TEMP/chezhi-l2-fixture-runtime"
export CHEZHI_TEST_MIGRATOR_PASSWORD_FILE="$RUNNER_TEMP/chezhi-l2-fixture-migrator"
docker compose version
docker pull postgres:18.7-alpine
digest="$(docker image inspect postgres:18.7-alpine --format '{{index .RepoDigests 0}}')"
[[ "$digest" =~ ^(docker\.io/library/)?postgres@sha256:[0-9a-f]{64}$ ]]
export CHEZHI_TEST_PG_IMAGE="$digest"
c=(docker compose -f migration/linux/compose.loopback-fixture.yml)
cleanup() {
    "${c[@]}" down --volumes --remove-orphans
    rm -f "$CHEZHI_TEST_PASSWORD_FILE" "$CHEZHI_TEST_RUNTIME_PASSWORD_FILE" "$CHEZHI_TEST_MIGRATOR_PASSWORD_FILE"
}
trap cleanup EXIT
umask 077
for file in "$CHEZHI_TEST_PASSWORD_FILE" "$CHEZHI_TEST_RUNTIME_PASSWORD_FILE" "$CHEZHI_TEST_MIGRATOR_PASSWORD_FILE"; do
    openssl rand -hex 32 | tr -d '\n' > "$file"
    chmod 0444 "$file" # disposable synthetic fixture only
done
"${c[@]}" config --quiet
"${c[@]}" up -d --wait --wait-timeout 90 postgres
"${c[@]}" exec -T postgres sh -ec '
    export PGPASSWORD="$(cat /run/secrets/fixture_password)"
    export FIXTURE_RUNTIME="$(cat /run/secrets/fixture_runtime_password)"
    export FIXTURE_MIGRATOR="$(cat /run/secrets/fixture_migrator_password)"
    exec psql -X -w -h 127.0.0.1 -p 55439 -U fixture_owner -d fixture_db -v ON_ERROR_STOP=1
' <<'SQL'
\getenv runtime_password FIXTURE_RUNTIME
\getenv migrator_password FIXTURE_MIGRATOR
BEGIN;
SET LOCAL password_encryption = 'scram-sha-256';
CREATE ROLE fixture_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'migrator_password';
CREATE ROLE fixture_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'runtime_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA fixture_app AUTHORIZATION fixture_migrator;
SET LOCAL ROLE fixture_migrator;
CREATE TABLE fixture_app.probe (id integer PRIMARY KEY, value text NOT NULL);
INSERT INTO fixture_app.probe VALUES (1, 'persisted');
GRANT USAGE ON SCHEMA fixture_app TO fixture_runtime;
GRANT SELECT ON fixture_app.probe TO fixture_runtime;
COMMIT;
SQL
"${c[@]}" run --rm --no-deps probe
"${c[@]}" run --rm --no-deps outside
id="$("${c[@]}" ps -q postgres)"
test -n "$id"
test "$(docker inspect "$id" --format '{{.HostConfig.PublishAllPorts}}')" = false
test "$(docker inspect "$id" --format '{{len .HostConfig.PortBindings}}')" = 0
test "$(docker inspect "$id" --format '{{.HostConfig.Memory}}')" = 402653184
"${c[@]}" up -d --force-recreate --wait --wait-timeout 90 postgres
new_id="$("${c[@]}" ps -q postgres)"
test -n "$new_id"
test "$new_id" != "$id"
"${c[@]}" run --rm --no-deps probe
"${c[@]}" run --rm --no-deps outside
echo 'compose_pg18_persistence_and_loopback_contract PASS'
