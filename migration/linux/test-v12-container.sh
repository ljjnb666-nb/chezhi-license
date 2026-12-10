#!/usr/bin/env bash
# GitHub-hosted CI only: synthetic fresh V12 database, no existing data.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ ]]
[[ "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
prefix="chezhi-l2-real-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
root="$(mktemp -d "$RUNNER_TEMP/chezhi-l2-real.XXXXXXXX")"
compose=(docker compose -p "$prefix" -f migration/linux/compose.runtime-candidate.yml --profile runtime)
admin_compose=(docker compose -p "$prefix" -f migration/linux/compose.runtime-candidate.yml -f migration/linux/compose.admin-candidate.yml --profile runtime --profile admin)
export CHEZHI_ADMIN_INPUTS="$root/admin"
export CHEZHI_ADMIN_HOST=admin.fixture.invalid
export CHEZHI_ADMIN_GATEWAY_IMAGE=chezhi-l2-admin-gateway:ci
export CHEZHI_PG_VOLUME="$prefix-data"
export CHEZHI_ORIGIN_INPUTS="$root/runtime"
export CHEZHI_GATEWAY_INPUTS="$root/gateway"
export CHEZHI_LICENSE_HOST=license.fixture.invalid
export CHEZHI_ORIGIN_IMAGE=chezhi-l2-origin:ci
export CHEZHI_LICENSE_GATEWAY_IMAGE=chezhi-l2-license-gateway:ci
cleanup() {
    if test -n "${CHEZHI_PG_IMAGE:-}"; then "${admin_compose[@]}" down --remove-orphans >/dev/null 2>&1 || true; fi
    docker rm -fv "$prefix-wrong-signer" "$prefix-gateway" "$prefix-origin" "$prefix-pg" >/dev/null 2>&1 || true
    docker network rm "$prefix-net" >/dev/null 2>&1 || true
    docker volume rm "$prefix-data" "$prefix-empty" >/dev/null 2>&1 || true
    sudo rm -rf -- "$root"
}
trap cleanup EXIT
umask 077
mkdir "$root/setup" "$root/runtime" "$root/gateway" "$root/admin"
mkdir "$root/bootstrap"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=migration/linux python3 - "$root/bootstrap" "$prefix" <<'PY'
import hashlib,sys
from fresh_inputs import prepare
identity=hashlib.sha256(sys.argv[2].encode()).hexdigest()[:32]
assert prepare(sys.argv[1],identity,allow_new=True)["state"]=="committed"
PY
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=migration/linux python3 - "$root/bootstrap" "$prefix" <<'PY'
import hashlib,sys
from fresh_inputs import prepare
identity=hashlib.sha256(sys.argv[2].encode()).hexdigest()[:32]
assert prepare(sys.argv[1],identity)["state"]=="committed"
PY
cp "$root/bootstrap/secrets/pg-password" "$root/pg-password"
cp "$root/bootstrap/secrets/runtime-password" "$root/runtime-password"
cp "$root/bootstrap/secrets/owner-password" "$root/setup/owner-password"
cp "$root/bootstrap/secrets/csrf-key" "$root/runtime/csrf-key"
cp "$root/bootstrap/secrets/signing-key" "$root/runtime/signing-key"
mkdir "$root/runtime/recovery"
cp "$root/bootstrap/secrets/active" "$root/runtime/recovery/active"
printf 'postgres://chezhi_migrator:%s@127.0.0.1:55439/chezhi?sslmode=disable\n' "$(cat "$root/pg-password")" > "$root/setup/migration-url"
printf 'postgres://chezhi_runtime:%s@127.0.0.1:55439/chezhi?sslmode=disable\n' "$(cat "$root/runtime-password")" > "$root/runtime/runtime-url"
echo 'compose_fresh_private_bootstrap_bundle_reopen PASS'
for scope in runtime gateway; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=127.0.0.1 \
      -addext subjectAltName=IP:127.0.0.1 -keyout "$root/$scope/tls-key" \
      -out "$root/$scope/tls-cert" >/dev/null 2>&1
done
cp "$root/runtime/tls-cert" "$root/gateway/origin-ca"
cp "$root/runtime/tls-cert" "$root/admin/origin-ca"
printf '%s\n' fixture-team "$(printf '%064d' 0)" operator@example.invalid > "$root/admin/access.conf"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=admin.fixture.invalid \
  -addext subjectAltName=DNS:admin.fixture.invalid -keyout "$root/admin/tls-key" \
  -out "$root/admin/tls-cert" >/dev/null 2>&1
cp "$root/admin/tls-cert" "$root/probe-admin-ca"
chmod 0444 "$root/probe-admin-ca"
sudo chown -R 65534:65534 "$root/admin"
# Synthetic initialization inputs only. Production must not copy these
# world-readable fixture password modes or use a superuser migration login.
chmod 0444 "$root/pg-password" "$root/runtime-password"
sudo chown -R 65532:65532 "$root/setup" "$root/runtime"
sudo chown -R 65533:65533 "$root/gateway"
docker pull postgres:18.7-alpine
image="$(docker image inspect postgres:18.7-alpine --format '{{index .RepoDigests 0}}')"
[[ "$image" =~ ^(docker\.io/library/)?postgres@sha256:[0-9a-f]{64}$ ]]
export CHEZHI_PG_IMAGE="$image"
docker volume create --label "com.chezhi.fixture-project=$prefix" "$prefix-data" >/dev/null
docker network create --internal "$prefix-net" >/dev/null
docker run -d --name "$prefix-pg" --network "$prefix-net" --memory 384m --pids-limit 128 \
    --mount "type=volume,src=$prefix-data,dst=/var/lib/postgresql" \
    --env POSTGRES_USER=chezhi_migrator --env POSTGRES_DB=chezhi \
    --env POSTGRES_PASSWORD_FILE=/run/pg-password --env PGPORT=55439 \
    --mount "type=bind,src=$root/pg-password,dst=/run/pg-password,readonly" \
    --mount "type=bind,src=$root/runtime-password,dst=/run/runtime-password,readonly" \
    "$image" -c listen_addresses=127.0.0.1 -c port=55439 -c shared_buffers=64MB -c max_connections=20 >/dev/null
for i in $(seq 1 60); do
    if docker exec "$prefix-pg" pg_isready -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi >/dev/null; then break; fi
    sleep 1
done
docker exec "$prefix-pg" pg_isready -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi >/dev/null
sql() {
    docker exec -i "$prefix-pg" sh -ec '
      export PGPASSWORD="$(cat /run/pg-password)"
      export FIXTURE_RUNTIME="$(cat /run/runtime-password)"
      exec psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi -v ON_ERROR_STOP=1 "$@"
    ' sh "$@"
}
sql <<'SQL'
\getenv runtime_password FIXTURE_RUNTIME
SET password_encryption = 'scram-sha-256';
CREATE ROLE chezhi_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'runtime_password';
SQL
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
# Use ordinary V11 initialization without enabling recovery mode until
# the explicit offline V12 migration below.
docker run --rm "${common[@]}" \
  --mount "type=bind,src=$root/setup,dst=/setup,readonly" \
  --env CHEZHI_DATABASE_URL_FILE=/setup/migration-url \
  chezhi-l2-origin:ci db-init
sql < migration/postgres_runtime_grants.sql
migrate db-set-mode chezhi server
migrate db-owner-init
public="$(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=migration/linux python3 - "$root/bootstrap" "$prefix" <<'PY'
import hashlib,sys
from fresh_inputs import signing_public
print(signing_public(sys.argv[1],hashlib.sha256(sys.argv[2].encode()).hexdigest()[:32]))
PY
)"
[[ "$public" =~ ^[0-9a-f]{64}$ ]]
migrate db-set-signing-key chezhi none "$public"
# A repeated registration must not rotate or reinitialize the signing identity.
if migrate db-set-signing-key chezhi none "$public" >/dev/null 2>&1; then
    echo 'unexpected signing policy reinitialization' >&2
    exit 1
fi
recovery_mode=production
recovery_active=/runtime/recovery/active
migrate db-card-recovery-status chezhi chezhi_runtime | grep -F V11_UNMIGRATED
migrate db-card-recovery-migrate chezhi chezhi_runtime
migrate db-card-recovery-status chezhi chezhi_runtime | grep -F V12_REGISTERED
migrate db-check --migrator
# Pin the full identity BEFORE replacing the original fixture containers.
# The trusted baseline in this CI is the deliberately initialized V12 DB,
# not an observation of the candidate Compose stack after adoption.
sql -Atq -c "$(PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/database_identity.py query)" \
    | PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/database_identity.py digest-with-public "$public" > "$root/expected-db-identity"
echo 'compose_bootstrap_signing_public_database_binding PASS'
sudo rm -- "$root/setup/owner-password"
runtime_flags=(--mount "type=bind,src=$root/runtime,dst=/runtime,readonly"
    --env CHEZHI_MODE=server --env CHEZHI_LISTEN=127.0.0.1:18443
    --env CHEZHI_PUBLIC_ORIGIN=https://127.0.0.1:18443
    --env CHEZHI_DIAGNOSTICS=127.0.0.1:18444
    --env CHEZHI_DATABASE_URL_FILE=/runtime/runtime-url
    --env CHEZHI_CSRF_KEY_FILE=/runtime/csrf-key
    --env CHEZHI_TLS_CERT=/runtime/tls-cert --env CHEZHI_TLS_KEY=/runtime/tls-key
    --env CHEZHI_SIGNING_KEY_FILE=/runtime/signing-key
    --env CHEZHI_CARD_RECOVERY=production --env CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/runtime/recovery/active)
docker run --rm "${common[@]}" "${runtime_flags[@]}" chezhi-l2-origin:ci db-check --runtime
# A different, valid seed must fail the actual server startup policy.
openssl rand -hex 32 > "$root/wrong-signing-key"
! cmp -s "$root/bootstrap/secrets/signing-key" "$root/wrong-signing-key"
chmod 0600 "$root/wrong-signing-key"
sudo chown 65532:65532 "$root/wrong-signing-key"
docker run -d --name "$prefix-wrong-signer" "${common[@]}" "${runtime_flags[@]}" \
    --mount "type=bind,src=$root/wrong-signing-key,dst=/wrong-signing-key,readonly" \
    --env CHEZHI_SIGNING_KEY_FILE=/wrong-signing-key chezhi-l2-origin:ci >/dev/null
wrong_status="$(timeout 30s docker wait "$prefix-wrong-signer")"
test "$wrong_status" = 1
docker logs "$prefix-wrong-signer" 2>&1 | grep -Fq 'signing key does not match database policy'
docker rm "$prefix-wrong-signer" >/dev/null
sudo rm -- "$root/wrong-signing-key"
echo 'compose_wrong_signing_seed_startup_denied PASS'
docker run -d --name "$prefix-origin" "${common[@]}" "${runtime_flags[@]}" chezhi-l2-origin:ci >/dev/null
for i in $(seq 1 40); do
    if docker exec "$prefix-origin" /chezhi-server health-probe >/dev/null 2>&1; then break; fi
    sleep 1
done
docker exec "$prefix-origin" /chezhi-server health-probe
docker run -d --name "$prefix-gateway" "${common[@]}" \
    --mount "type=bind,src=$root/gateway,dst=/gateway,readonly" \
    --env CHEZHI_GATEWAY_HOST=license.fixture.invalid \
    --env CHEZHI_GATEWAY_ORIGIN_CA=/gateway/origin-ca \
    --env CHEZHI_GATEWAY_TLS_CERT=/gateway/tls-cert \
    --env CHEZHI_GATEWAY_TLS_KEY=/gateway/tls-key \
    chezhi-l2-license-gateway:ci >/dev/null
# Use only public fixture cert for independent TLS verification.
sudo cp "$root/gateway/tls-cert" "$root/probe-ca"
sudo chmod 0444 "$root/probe-ca"
probe() {
    docker run --rm "${common[@]}" \
      --mount "type=bind,src=$root/probe-ca,dst=/probe-ca,readonly" \
      --entrypoint curl chezhi-l2-admin-gateway:ci \
      --noproxy '*' --cacert /probe-ca --max-time 4 --silent --show-error \
      -H 'Host: license.fixture.invalid' "$@"
}
for i in $(seq 1 15); do
    if status="$(probe -o /dev/null -w '%{http_code}' https://127.0.0.1:18445/)"; then break; fi
    sleep 1
done
test "$status" = 404
status="$(probe -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{}' https://127.0.0.1:18445/api/v2/licenses/challenge)"
case "$status" in 400|403) ;; *) exit 1;; esac
echo 'fresh_v12_container_origin_and_v2_gateway PASS'

# Stop every writer before changing the namespace anchor. Keep the same
# external volume and exact fixture signing/recovery inputs.
for service in gateway origin pg; do
    docker stop "$prefix-$service" >/dev/null
done
docker rm "$prefix-gateway" "$prefix-origin" "$prefix-pg" >/dev/null
"${compose[@]}" config --quiet
PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/compose_install_fixture.py "$root"
anchor="$("${compose[@]}" ps -q postgres)"
origin_id="$("${compose[@]}" ps -q origin)"
gateway_id="$("${compose[@]}" ps -q license-gateway)"
test -n "$anchor" && test -n "$origin_id" && test -n "$gateway_id"
for id in "$anchor" "$origin_id" "$gateway_id"; do
    test "$(docker inspect "$id" --format '{{len .HostConfig.PortBindings}}')" = 0
    test "$(docker inspect "$id" --format '{{.HostConfig.RestartPolicy.Name}}')" = no
done
common=(--network "container:$anchor" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 192m --pids-limit 64)
docker exec "$origin_id" /chezhi-server health-probe
docker run --rm "${common[@]}" "${runtime_flags[@]}" chezhi-l2-origin:ci db-check --runtime
for i in $(seq 1 15); do
    if status="$(probe -o /dev/null -w '%{http_code}' https://127.0.0.1:18445/)"; then break; fi
    sleep 1
done
test "$status" = 404
status="$(probe -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
    -d '{}' https://127.0.0.1:18445/api/v2/licenses/challenge)"
case "$status" in 400|403) ;; *) exit 1;; esac
# Optional isolated admin gateway: no real Access credentials, JWKS egress
# or public ingress. Test the actual TLS server and fail-closed boundaries.
"${admin_compose[@]}" config --quiet
# Admin gateway has already been created by the installation transaction.
admin_id="$("${admin_compose[@]}" ps -q admin-gateway)"
test -n "$admin_id"
test "$(docker inspect "$admin_id" --format '{{len .HostConfig.PortBindings}}')" = 0
test "$(docker inspect "$admin_id" --format '{{.Config.User}}')" = 65534:65534
test "$(docker inspect "$admin_id" --format '{{.HostConfig.ReadonlyRootfs}}')" = true
test "$(docker inspect "$admin_id" --format '{{.HostConfig.Memory}}')" = 134217728
test "$(docker inspect "$admin_id" --format '{{len .Mounts}}')" = 1
test "$(docker inspect "$admin_id" --format '{{(index .Mounts 0).Destination}}')" = /admin
test "$(docker inspect "$admin_id" --format '{{(index .Mounts 0).RW}}')" = false
admin_probe() {
    docker run --rm "${common[@]}" \
      --mount "type=bind,src=$root/probe-admin-ca,dst=/probe-ca,readonly" \
      --entrypoint curl chezhi-l2-admin-gateway:ci \
      --noproxy '*' --cacert /probe-ca --max-time 4 --silent --show-error \
      --resolve admin.fixture.invalid:18447:127.0.0.1 \
      -o /dev/null -w '%{http_code}' "$@"
}
for i in $(seq 1 15); do
    if status="$(admin_probe -H 'Host: admin.fixture.invalid' https://admin.fixture.invalid:18447/login)"; then break; fi
    sleep 1
done
test "$status" = 403
test "$(admin_probe -H 'Host: admin.fixture.invalid' -H 'Cf-Access-Jwt-Assertion: malformed' https://admin.fixture.invalid:18447/login)" = 403
test "$(admin_probe -H 'Host: foreign.fixture.invalid' https://admin.fixture.invalid:18447/login)" = 404
test "$(admin_probe -H 'Host: admin.fixture.invalid' https://admin.fixture.invalid:18447/readyz)" = 404
test "$(admin_probe -H 'Host: admin.fixture.invalid' https://admin.fixture.invalid:18447/api/v2/licenses/challenge)" = 404
echo 'compose_admin_tls_default_deny_and_mount_isolation PASS'
PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/compose_lifecycle_fixture.py "$root"
# M14: synthetic one-shot backup in the already verified private namespace.
# The separate worker receives only its own privileged database credentials
# and the fixture recovery key. None is added to the origin/gateway mounts.
mkdir "$root/m14-input" "$root/m14-output"
sudo cp "$root/setup/migration-url" "$root/m14-input/migration-url"
sudo cp "$root/runtime/recovery/active" "$root/m14-input/active"
printf '127.0.0.1:55439:chezhi:chezhi_migrator:%s\n' "$(cat "$root/pg-password")" > "$root/m14-input/pgpass"
sudo chmod 0600 "$root/m14-input/"*
sudo chown -R 65535:65535 "$root/m14-input" "$root/m14-output"
PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/compose_daily_fixture.py "$root"
# Independently check the published exact file inventory and both digests.
# This is local backup integrity, not evidence of an independent restore.
sudo python3 - "$root/m14-output" <<'PY'
import hashlib
import json
import pathlib
import re
import stat
import sys
root = pathlib.Path(sys.argv[1])
dirs = [p for p in root.iterdir() if p.name != ".daily.lock"]
assert len(dirs) == 1
pair = dirs[0]
assert re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}", pair.name)
assert pair.is_dir() and not pair.is_symlink() and stat.S_IMODE(pair.stat().st_mode) == 0o700
assert {p.name for p in pair.iterdir()} == {"manifest.json", "database.dump", "vault.archive"}
m = json.loads((pair/"manifest.json").read_bytes())
assert m["version"] == 1 and m["id"] == pair.name and m["database"] == "chezhi"
assert [f["name"] for f in m["files"]] == ["database.dump", "vault.archive"]
for name in ("manifest.json", "database.dump", "vault.archive"):
    p = pair/name
    info = p.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == 65535 and info.st_nlink == 1
for entry in m["files"]:
    p = pair/entry["name"]
    assert p.stat().st_size == entry["bytes"] > 0
    with p.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == entry["sha256"]
print("compose_m14_local_pair_integrity PASS")
PY
docker exec "$origin_id" /chezhi-server health-probe
echo 'compose_m14_daily_pair_idempotence_and_origin_health PASS'
# Dedicated maintenance pair: no daily reuse, exact transaction context.
"${admin_compose[@]}" stop admin-gateway license-gateway origin
for id in "$admin_id" "$gateway_id" "$origin_id"; do
    test "$(docker inspect "$id" --format '{{.State.Status}}')" = exited
done
system_id() {
    docker exec "$anchor" psql -X -w -U chezhi_migrator -d chezhi -Atqc 'SELECT system_identifier FROM pg_control_system()'
}
no_other_clients() {
    test "$(docker exec "$anchor" psql -X -w -U chezhi_migrator -d chezhi -Atqc \
      "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'")" = 0
}
system_before="$(system_id)"
[[ "$system_before" =~ ^[0-9]{10,25}$ ]]
no_other_clients
frozen_at="$(date -u +%s)"
transaction_id="$(openssl rand -hex 16)"
pair_id="$(date -u +%Y%m%dT%H%M%SZ)-$(printf '%s' "$transaction_id" | cut -c1-16)"
read -r deployment_id manifest_digest < <(python3 - "$root/controller/transaction.json" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    data=json.load(f)
assert data["phase"] == "committed" and data["operation"] == "start"
print(data["deployment_id"],data["manifest_sha256"])
PY
)
mkdir "$root/m14-upgrade"
sudo chown 65535:65535 "$root/m14-upgrade"
fresh="$(docker run --rm --pull never --network "container:$anchor" --read-only \
      --cap-drop ALL --security-opt no-new-privileges --memory 256m --pids-limit 64 \
      --tmpfs /var/lib/postgresql:rw,noexec,nosuid,nodev,size=1m \
      --mount "type=bind,src=$root/m14-input,dst=/backup-input,readonly" \
      --mount "type=bind,src=$root/m14-upgrade,dst=/pairs" \
      --env CHEZHI_MODE=server --env CHEZHI_CARD_RECOVERY=production \
      --env CHEZHI_DATABASE_URL_FILE=/backup-input/migration-url \
      --env CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/backup-input/active \
      chezhi-l2-paired-backup:ci db-card-recovery-pair chezhi /pairs "$pair_id" \
      /usr/local/bin/pg_dump /usr/local/bin/pg_restore /backup-input/pgpass)"
[[ "$fresh" =~ ^PAIRED_BACKUP_CREATED[[:space:]]manifest_sha256=([0-9a-f]{64})$ ]]
pair_digest="$(printf '%s' "$fresh" | cut -d= -f2)"
no_other_clients
system_after="$(system_id)"
for id in "$admin_id" "$gateway_id" "$origin_id"; do
    test "$(docker inspect "$id" --format '{{.State.Status}}')" = exited
done
sudo env PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/upgrade_backup_gate.py \
    --root "$root/m14-upgrade" --pair-id "$pair_id" --pair-sha256 "$pair_digest" \
    --transaction-id "$transaction_id" --deployment-id "$deployment_id" --manifest-sha256 "$manifest_digest" \
    --system-id "$system_before" --observed-system-id "$system_after" --frozen-at "$frozen_at" \
    | grep -F '"state":"local_pair_verified"'
echo 'compose_m14_fresh_quiesced_upgrade_pair PASS'
# Rehearse the exact quiesced pair in a NEW network-none container.
# Independent copies are synthetic; this is not off-device custody.
rehearsal_image=chezhi-l2-paired-rehearsal:ci
rehearsal_uid="$(docker run --rm --pull never --network none --entrypoint id "$rehearsal_image" -u)"
rehearsal_gid="$(docker run --rm --pull never --network none --entrypoint id "$rehearsal_image" -g)"
[[ "$rehearsal_uid" =~ ^[1-9][0-9]*$ && "$rehearsal_gid" =~ ^[1-9][0-9]*$ ]]
mkdir "$root/rehearsal-pair" "$root/rehearsal-keys" "$root/rehearsal-scratch"
sudo cp -a "$root/m14-upgrade/$pair_id" "$root/rehearsal-pair/$pair_id"
sudo cp "$root/m14-input/active" "$root/rehearsal-keys/active"
sudo chmod 0600 "$root/rehearsal-keys/active"
sudo chown -R "$rehearsal_uid:$rehearsal_gid" "$root/rehearsal-pair" "$root/rehearsal-keys" "$root/rehearsal-scratch"
# The expected binary hash comes from the actual source origin, not the
# rehearsal image itself. This checks build equivalence, not publisher trust.
docker cp "$origin_id:/chezhi-server" "$root/rehearsal-expected-server"
binary_digest="$(sha256sum "$root/rehearsal-expected-server" | cut -d' ' -f1)"
rm -- "$root/rehearsal-expected-server"
rehearse() {
    docker run --rm --pull never --network none --read-only \
      --cap-drop ALL --security-opt no-new-privileges --memory 384m --pids-limit 128 \
      --tmpfs /var/lib/postgresql:rw,noexec,nosuid,nodev,size=1m \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
      --mount "type=bind,src=$root/rehearsal-pair,dst=/received,readonly" \
      --mount "type=bind,src=$root/rehearsal-keys,dst=/keys,readonly" \
      --mount "type=bind,src=$root/rehearsal-scratch,dst=/scratch" \
      "$rehearsal_image" /received "$pair_id" "$1" /keys /chezhi-server "$binary_digest" /scratch server
}
# Wrong trusted digest must fail before cluster creation.
if rehearse "$(printf '%064d' 0)" >"$root/rehearsal-negative.log" 2>&1; then
    echo 'wrong manifest digest accepted' >&2
    exit 1
fi
grep -Fx 'PAIR_REHEARSAL_HOLD stage=preflight_or_cleanup' "$root/rehearsal-negative.log"
rehearse "$pair_digest" > "$root/rehearsal-report.json"
python3 - "$root/rehearsal-report.json" "$pair_id" "$pair_digest" "$binary_digest" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    report=json.load(f)
assert report["schema"] == "chezhi.pair.rehearsal-evidence.v1"
assert report["pair_id"] == sys.argv[2] and report["manifest_sha256"] == sys.argv[3]
assert report["server_binary_sha256"] == sys.argv[4] and report["postgres_major"] == 18
assert report["database"] == "chezhi"
assert set(report["checks"]) == {"native_database_restore","ordinary_data_and_sequences_equal",
    "deployment_identity_and_grants","vault_restore_and_authentication","expected_inventory_equality"}
assert all(v is True for v in report["checks"].values())
assert report["ordinary_tables"] > 0 and report["ordinary_rows"] > 0
assert report["full_recovery_receipt"] is False and report["deletion_authorized"] is False
assert set(report["pending"]) == {"off_device_ciphertext_durable","trusted_pair_digests_independent_custody",
    "authorization_and_reveal","independent_key_custody"}
print("compose_m14_networkless_native_restore_and_inventory PASS")
PY
test -z "$(sudo ls -A "$root/rehearsal-scratch")"
# The source DB remains stopped for writers, with its original identity.
test "$(system_id)" = "$system_before"
no_other_clients
for id in "$admin_id" "$gateway_id" "$origin_id"; do
    test "$(docker inspect "$id" --format '{{.State.Status}}')" = exited
done
sudo env PYTHONDONTWRITEBYTECODE=1 python3 migration/linux/upgrade_backup_gate.py \
    --root "$root/m14-upgrade" --pair-id "$pair_id" --pair-sha256 "$pair_digest" \
    --transaction-id "$transaction_id" --deployment-id "$deployment_id" --manifest-sha256 "$manifest_digest" \
    --system-id "$system_before" --observed-system-id "$system_before" --frozen-at "$frozen_at" \
    | grep -F '"state":"local_pair_verified"'
echo 'compose_m14_source_preserved_after_isolated_restore PASS'
# No actual version switch, migration or production authorization follows.
"${admin_compose[@]}" stop admin-gateway
"${admin_compose[@]}" rm -f admin-gateway
"${compose[@]}" down
docker volume inspect "$prefix-data" >/dev/null
# A missing PG_VERSION must fail rather than silently initialize a new cluster.
docker volume create "$prefix-empty" >/dev/null
export CHEZHI_PG_VOLUME="$prefix-empty"
if rejected="$("${compose[@]}" run --rm --no-deps postgres 2>&1)"; then
    echo 'unexpected startup on empty volume' >&2
    exit 1
fi
printf '%s\n' "$rejected" | grep -F 'existing PG18 data required' >/dev/null
export CHEZHI_PG_VOLUME="$prefix-data"
echo 'compose_existing_pg18_runtime_and_empty_volume_rejection PASS'
