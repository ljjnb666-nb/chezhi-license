#!/usr/bin/env bash
# Exercise the real reviewed staging run path with a synthetic binary and
# fixed private home. No connection to a real PostgreSQL or phone.
set -euo pipefail
umask 077
src="$(cd -- "$(dirname -- "$0")" && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home"
mkdir -m 700 "$HOME" "$HOME/.chezhi-license-staging" "$tmp/mock"
root="$HOME/.chezhi-license-staging"
printf 'loopback-staging-v1\n' > "$root/initialized"
sed -e '/^case "$HOME" in /c\:' -e '/^\[ "$(uname -m)" = aarch64 \]/c\:' "$src/staging.sh" > "$tmp/staging.sh"
for cmd in initdb pg_ctl psql pg_dump pg_restore openssl curl; do
    printf '#!/bin/bash\nexit 0\n' > "$tmp/mock/$cmd"
    chmod 700 "$tmp/mock/$cmd"
done
export PATH="$tmp/mock:$PATH"
cat > "$root/chezhi-server" <<'FIXTURE'
#!/bin/bash
set -euo pipefail
if [ "$#" -gt 0 ]; then
    [ "$1" = db-check ] && [ "$2" = --runtime ]
    exit
fi
printf '%s\n' "$CHEZHI_CARD_RECOVERY" "$CHEZHI_CARD_RECOVERY_ACTIVE_FILE" "$CHEZHI_CARD_RECOVERY_RETAINED_FILES" > "$HOME/recovery-env"
FIXTURE
chmod 700 "$root/chezhi-server"
sha256sum "$root/chezhi-server" | cut -d ' ' -f1 > "$root/binary-sha256"
# Inherited configuration must never enable production.
CHEZHI_CARD_RECOVERY=production CHEZHI_CARD_RECOVERY_ACTIVE_FILE=/untrusted bash "$tmp/staging.sh" run
test "$(wc -c < "$HOME/recovery-env")" -eq 3
mkdir -m 700 "$root/card-recovery-keys"
vault="$root/card-recovery-keys"
marker="$root/card-recovery-enabled"
printf 'production\n' > "$marker"
reject() {
    rm -f "$HOME/recovery-env"
    if bash "$tmp/staging.sh" run; then echo 'invalid recovery configuration accepted'; exit 1; fi
    test ! -e "$HOME/recovery-env"
}
reject
head -c 32 /dev/zero > "$vault/active"
chmod 644 "$vault/active"
reject
chmod 600 "$vault/active"
retained="$vault/retained-0123456789abcdef0123456789abcdef"
head -c 32 /dev/zero > "$retained"
bash "$tmp/staging.sh" run
printf '%s\n' production "$vault/active" "$retained" > "$tmp/expected"
cmp "$HOME/recovery-env" "$tmp/expected"
ln -s "$vault/active" "$vault/retained-11111111111111111111111111111111"
reject
rm "$vault/retained-11111111111111111111111111111111"
chmod 644 "$marker"
reject
chmod 600 "$marker"
rm "$marker"
bash "$tmp/staging.sh" run
test "$(wc -c < "$HOME/recovery-env")" -eq 3
echo 'PASS persistent V12 startup configuration, legacy defaults, inherited environment isolation and file custody'
