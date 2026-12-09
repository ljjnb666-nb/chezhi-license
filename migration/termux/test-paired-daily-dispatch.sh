#!/usr/bin/env bash
# Exercise actual dispatcher with mock native tools, never a live database.
set -euo pipefail
umask 077
src="$(cd -- "$(dirname -- "$0")" && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home"
root="$HOME/.chezhi-license-staging"
mkdir -m 700 "$HOME" "$root" "$tmp/mock"
printf 'loopback-staging-v1\n' > "$root/initialized"
sed -e '/^case "$HOME" in /c\:' -e '/^\[ "$(uname -m)" = aarch64 \]/c\:' "$src/managed-backup.sh" > "$tmp/backup.sh"
for cmd in pg_dump pg_restore curl; do
    printf '#!/bin/bash\nexit 0\n' > "$tmp/mock/$cmd"
done
cat > "$tmp/mock/psql" <<'FIXTURE'
#!/bin/bash
cat "$HOME/schema"
FIXTURE
chmod 700 "$tmp/mock/"*
export PATH="$tmp/mock:$PATH"
printf 'V12\n' > "$HOME/schema"
reject() {
    if bash "$tmp/backup.sh"; then echo 'invalid paired dispatch accepted'; exit 1; fi
    test ! -e "$HOME/called"
    test ! -e "$root/managed-daily"
}
reject
printf 'production\n' > "$root/card-recovery-enabled"
mkdir -m 700 "$root/card-recovery-keys"
reject
head -c 32 /dev/zero > "$root/card-recovery-keys/active"
cat > "$root/chezhi-server" <<'FIXTURE'
#!/bin/bash
set -euo pipefail
test "$CHEZHI_MODE" = server
test "$CHEZHI_CARD_RECOVERY" = production
test "$CHEZHI_DATABASE_URL_FILE" = "$HOME/.chezhi-license-staging/migration-url"
test "$1" = db-card-recovery-pair-daily
test "$2" = chezhi
test "$#" = 6
printf '%s\n' "$@" > "$HOME/called"
FIXTURE
chmod 700 "$root/chezhi-server"
sha256sum "$root/chezhi-server" | cut -d ' ' -f1 > "$root/binary-sha256"
CHEZHI_DATABASE_URL=untrusted CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/untrusted bash "$tmp/backup.sh"
test -s "$HOME/called"
test ! -e "$root/managed-daily"
rm "$HOME/called"
printf 'V11\n' > "$HOME/schema"
reject
printf 'HOLD\n' > "$HOME/schema"
reject
printf 'PASS V12-only daily dispatch, missing keys/marker and schema mismatch HOLD, no ordinary fallback\n'
