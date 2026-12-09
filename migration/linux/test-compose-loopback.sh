#!/usr/bin/env bash
# Disposable GitHub-hosted CI only. Never run this against a real deployment.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${COMPOSE_PROJECT_NAME:-}" = chezhi-l2-fixture
test "$CHEZHI_TEST_PASSWORD_FILE" = "$RUNNER_TEMP/chezhi-l2-fixture-password"
docker compose version
docker pull postgres:18.7-alpine
digest="$(docker image inspect postgres:18.7-alpine --format '{{index .RepoDigests 0}}')"
[[ "$digest" =~ ^(docker\.io/library/)?postgres@sha256:[0-9a-f]{64}$ ]]
export CHEZHI_TEST_PG_IMAGE="$digest"
c=(docker compose -f migration/linux/compose.loopback-fixture.yml)
cleanup() {
    "${c[@]}" down --volumes --remove-orphans
    rm -f "$CHEZHI_TEST_PASSWORD_FILE"
}
trap cleanup EXIT
umask 077
openssl rand -hex 32 | tr -d '\n' > "$CHEZHI_TEST_PASSWORD_FILE"
chmod 0444 "$CHEZHI_TEST_PASSWORD_FILE"
"${c[@]}" config --quiet
"${c[@]}" up -d --wait --wait-timeout 90 postgres
"${c[@]}" run --rm --no-deps probe
"${c[@]}" run --rm --no-deps outside
id="$("${c[@]}" ps -q postgres)"
test -n "$id"
test "$(docker inspect "$id" --format '{{.HostConfig.PublishAllPorts}}')" = false
test "$(docker inspect "$id" --format '{{len .HostConfig.PortBindings}}')" = 0
test "$(docker inspect "$id" --format '{{.HostConfig.Memory}}')" = 402653184
echo 'compose_loopback_contract PASS'
