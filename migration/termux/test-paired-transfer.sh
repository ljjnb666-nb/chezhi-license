#!/usr/bin/env bash
# Real age + real native PG18 archive; synthetic rows, no production data.
set -euo pipefail
umask 077
src="$(cd -- "$(dirname -- "$0")" && pwd -P)"
tmp="$(mktemp -d)"
id=''
cleanup() {
    if [ -n "$id" ]; then docker rm -f "$id" >/dev/null || true; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir -m 700 "$tmp/pairs" "$tmp/out" "$tmp/keys" "$tmp/received" "$tmp/bin"
pair_id=20261208T160000Z-0123456789abcdef
pair="$tmp/pairs/$pair_id"
mkdir -m 700 "$pair"
touch "$tmp/pairs/.daily.lock"
id="$(docker run -d --network none -e POSTGRES_PASSWORD=ci_ephemeral_only postgres:18.7-alpine)"
for i in $(seq 1 30); do
    if docker exec "$id" sh -ec 'test "$(cat /proc/1/comm)" = postgres && pg_isready -U postgres -d postgres' >/dev/null 2>&1; then break; fi
    sleep 1
done
docker exec -u postgres "$id" psql -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE TABLE chezhi_cards(id text PRIMARY KEY); INSERT INTO chezhi_cards VALUES ('synthetic'); CREATE SCHEMA chezhi_card_recovery; CREATE TABLE chezhi_card_recovery.expected(card_id text); CREATE TABLE chezhi_card_recovery.policy(singleton boolean); CREATE TABLE chezhi_card_recovery.sealed(ciphertext bytea); INSERT INTO chezhi_card_recovery.sealed VALUES (decode('010203','hex'));"
docker exec -u postgres "$id" pg_dump -U postgres -d postgres -Fc --no-owner --no-acl --exclude-table-data=chezhi_card_recovery.sealed > "$pair/database.dump"
printf 'opaque synthetic vault fixture\n' > "$pair/vault.archive"
python3 - "$pair" "$pair_id" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
files=[]
for n in ("database.dump","vault.archive"):
    b=(p/n).read_bytes()
    files.append(dict(name=n,bytes=len(b),sha256=hashlib.sha256(b).hexdigest()))
(p/"manifest.json").write_text(json.dumps(dict(version=1,id=sys.argv[2],created_utc="2026-12-08T16:00:00Z",database="postgres",files=files),separators=(",",":")))
PY
export FIXTURE_PG_CONTAINER="$id"
cat > "$tmp/bin/pg_restore" <<'MOCK'
#!/bin/bash
set -euo pipefail
case "$1" in
  --list) exec docker exec -i -u postgres "$FIXTURE_PG_CONTAINER" pg_restore --list < "$2";;
  --exit-on-error) [ "$2" = -f ] && [ "$3" = /dev/null ]; exec docker exec -i -u postgres "$FIXTURE_PG_CONTAINER" pg_restore --exit-on-error -f /dev/null < "$4";;
  *) exit 1;;
esac
MOCK
chmod 700 "$tmp/bin/pg_restore"
export PATH="$tmp/bin:$PATH"
age-keygen -o "$tmp/keys/identity" 2>/dev/null
age-keygen -o "$tmp/keys/wrong" 2>/dev/null
chmod 600 "$tmp/keys/"*
recipient="$(age-keygen -y "$tmp/keys/identity")"
manifest="$(sha256sum "$pair/manifest.json" | cut -d ' ' -f1)"
export_pair() { python3 "$src/paired-transfer.py" export "$tmp/pairs" "$pair_id" "$recipient" "$tmp/out" "$1"; }
if export_pair "$(printf '0%.0s' {1..64})"; then echo 'wrong manifest accepted'; exit 1; fi
(
    flock -x 9
    if export_pair "$manifest" 9>&-; then echo 'concurrent backup accepted'; exit 1; fi
) 9<"$tmp/pairs/.daily.lock"
export_pair "$manifest"
wire="$tmp/out/$pair_id.pair.age"
cipher="$(sha256sum "$wire" | cut -d ' ' -f1)"
if export_pair "$manifest"; then echo 'overwrite accepted'; exit 1; fi
receive() { python3 "$src/paired-transfer.py" receive "$1" "$2" "$tmp/received" "$pair_id" "$3" "$4"; }
if receive "$wire" "$tmp/keys/wrong" "$cipher" "$manifest"; then echo 'wrong key accepted'; exit 1; fi
if receive "$wire" "$tmp/keys/identity" "$cipher" "$(printf '0%.0s' {1..64})"; then echo 'wrong manifest accepted'; exit 1; fi
cp "$wire" "$tmp/tampered"
printf 'tamper' >> "$tmp/tampered"
if receive "$tmp/tampered" "$tmp/keys/identity" "$cipher" "$manifest"; then echo 'tamper accepted'; exit 1; fi
bad_cipher="$(sha256sum "$tmp/tampered" | cut -d ' ' -f1)"
if receive "$tmp/tampered" "$tmp/keys/identity" "$bad_cipher" "$manifest"; then echo 'tamper with recomputed digest accepted'; exit 1; fi
test ! -e "$tmp/received/$pair_id"
receive "$wire" "$tmp/keys/identity" "$cipher" "$manifest"
for name in manifest.json database.dump vault.archive; do cmp "$pair/$name" "$tmp/received/$pair_id/$name"; done
if receive "$wire" "$tmp/keys/identity" "$cipher" "$manifest"; then echo 'receive overwrite accepted'; exit 1; fi
test "$(find "$tmp/received" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 1
printf 'PASS PAIRED_TRANSFER real age and PG18 native archive, trusted digest and wrong-key/tamper/overwrite/lock denial, exact pair restored to private storage (not database restore)\n'

# Exercise the receiver sync against the same real native PG18 dump and age
# ciphertext. Transport is a local fixture directory, not an actual phone.
mkdir -m 700 "$tmp/custody" "$tmp/queue"
python3 - "$tmp/queue/jobs.json" "$pair_id" "$manifest" "$cipher" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({"schema":"chezhi.pair.sync-queue.v1","pairs":[
    {"id":sys.argv[2],"manifest_sha256":sys.argv[3],"ciphertext_sha256":sys.argv[4]},
    {"id":"20261208T170000Z-fedcba9876543210","manifest_sha256":"a"*64,"ciphertext_sha256":"b"*64}]}))
PY
queue_digest="$(sha256sum "$tmp/queue/jobs.json" | cut -d ' ' -f1)"
sync_pair() { python3 "$src/paired-sync.py" "$tmp/out" "$tmp/custody" "$1" "$tmp/queue/jobs.json" "$2"; }
if sync_pair "$tmp/keys/identity" "$(printf '0%.0s' {1..64})"; then echo 'wrong queue accepted'; exit 1; fi
if sync_pair "$tmp/keys/wrong" "$queue_digest"; then echo 'wrong key accepted by sync'; exit 1; fi
test ! -e "$tmp/custody/$pair_id"
(
    flock -x 9
    if sync_pair "$tmp/keys/identity" "$queue_digest" 9>&-; then echo 'concurrent sync accepted'; exit 1; fi
) 9<"$tmp/custody/.sync.lock"
sync_pair "$tmp/keys/identity" "$queue_digest" > "$tmp/sync-first.json"
sync_pair "$tmp/keys/identity" "$queue_digest" > "$tmp/sync-repeat.json"
python3 - "$tmp/sync-first.json" "$tmp/sync-repeat.json" <<'PY'
import json,sys
from pathlib import Path
for file,status in zip(sys.argv[1:],("copied_verified","already_verified")):
    result=json.loads(Path(file).read_text())
    assert result["restore_verified"] is False and result["deletion_authorized"] is False
    assert [x["status"] for x in result["pairs"]]==[status,"awaiting_transport"]
PY
cmp "$wire" "$tmp/custody/$pair_id/$pair_id.pair.age"
test "$(find "$tmp/custody/$pair_id" -mindepth 1 -maxdepth 1 -type f | wc -l)" -eq 2
mv "$wire" "$tmp/saved-wire"
sync_pair "$tmp/keys/identity" "$queue_digest" > "$tmp/sync-offline.json"
grep -F 'already_verified' "$tmp/sync-offline.json"
mv "$tmp/saved-wire" "$wire"
printf 'tamper' >> "$tmp/custody/$pair_id/$pair_id.pair.age"
if sync_pair "$tmp/keys/identity" "$queue_digest"; then echo 'corrupt custody accepted'; exit 1; fi
cmp "$wire" "$tmp/out/$pair_id.pair.age"
test -e "$pair/database.dump"
printf 'PASS PAIRED_SYNC real age and PG18, independent queue, atomic encrypted custody, retry, absent transport, corrupt custody denial, no source deletion\n'
