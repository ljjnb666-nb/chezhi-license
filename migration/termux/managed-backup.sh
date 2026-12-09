#!/usr/bin/env bash
# Daily logical backups for the private Termux staging cluster only.
set -euo pipefail
umask 077
export LC_ALL=C
die() { printf '%s\n' "$*" >&2; exit 1; }
case "$HOME" in /data/data/com.termux/files/home|/data/user/0/com.termux/files/home) ;; *) die 'Use Termux private home.';; esac
[ "$(uname -m)" = aarch64 ] || die 'ARM64 required.'
root="$HOME/.chezhi-license-staging"
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %a "$root")" = 700 ] || die 'Invalid staging root.'
[ "$(cat "$root/initialized")" = loopback-staging-v1 ] || die 'Not initialized.'
for cmd in pg_dump pg_restore psql curl flock sha256sum mktemp df date; do
    command -v "$cmd" >/dev/null || die "Missing dependency: $cmd"
done
# Identify the actual schema before choosing the backup mechanism. Never
# silently fall back to an authorization-only dump on V12.
for variable in $(compgen -v PG); do unset "$variable"; done
export PGPASSFILE="$root/pgpass" PGCONNECT_TIMEOUT=3 PGSSLMODE=disable
schema="$(psql -X -w -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi -At -v ON_ERROR_STOP=1 -c "SELECT CASE WHEN max(version)=11 AND count(*)=11 AND min(version)=1 AND to_regnamespace('chezhi_card_recovery') IS NULL THEN 'V11' WHEN max(version)=12 AND count(*)=12 AND min(version)=1 AND to_regnamespace('chezhi_card_recovery') IS NOT NULL THEN 'V12' ELSE 'HOLD' END FROM public.chezhi_schema")" || die 'Backup schema check failed.'
marker="$root/card-recovery-enabled"
if [ "$schema" = V12 ]; then
    [ -f "$marker" ] && [ ! -L "$marker" ] &&
        [ "$(stat -c '%a:%u:%s:%h' "$marker")" = "600:$(id -u):11:1" ] &&
        [ "$(cat "$marker")" = production ] || die 'V12 backup requires registered production marker.'
    vault="$root/card-recovery-keys"
    [ -d "$vault" ] && [ ! -L "$vault" ] &&
        [ "$(stat -c '%a:%u' "$vault")" = "700:$(id -u)" ] || die 'Invalid recovery key directory.'
    private_key() {
        [ -f "$1" ] && [ ! -L "$1" ] &&
            [ "$(stat -c '%a:%u:%s:%h' "$1")" = "600:$(id -u):32:1" ] || die 'Invalid recovery key file.'
    }
    private_key "$vault/active"
    retained="" count=0
    for key in "$vault"/retained-*; do
        [ -e "$key" ] || [ -L "$key" ] || continue
        [[ "${key##*/}" =~ ^retained-[0-9a-f]{32}$ ]] || die 'Invalid retained key name.'
        private_key "$key"
        count=$((count+1))
        [ "$count" -le 15 ] || die 'Too many retained keys.'
        retained="${retained:+$retained:}$key"
    done
    bin="$root/chezhi-server"
    [ -f "$bin" ] && [ ! -L "$bin" ] && [ -x "$bin" ] &&
        [ -f "$root/binary-sha256" ] && [ ! -L "$root/binary-sha256" ] &&
        [ "$(sha256sum "$bin" | cut -d ' ' -f1)" = "$(cat "$root/binary-sha256")" ] || die 'Unverified backup binary.'
    pairs="$root/managed-pairs"
    mkdir -p -m 700 "$pairs"
    [ ! -L "$pairs" ] && [ "$(stat -c '%a:%u' "$pairs")" = "700:$(id -u)" ] || die 'Invalid pair root.'
    curl --noproxy '*' --fail --silent --show-error --max-time 5 \
        --cacert "$root/tls-cert" https://127.0.0.1:18443/readyz >/dev/null
    exec env -i PATH="$PATH" HOME="$HOME" PREFIX="${PREFIX:-}" LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" TMPDIR="${TMPDIR:-}" \
        CHEZHI_MODE=server CHEZHI_CARD_RECOVERY=production \
        CHEZHI_DATABASE_URL_FILE="$root/migration-url" CHEZHI_CARD_RECOVERY_ACTIVE_FILE="$vault/active" \
        CHEZHI_CARD_RECOVERY_RETAINED_FILES="$retained" "$bin" db-card-recovery-pair-daily chezhi "$pairs" \
        "$(command -v pg_dump)" "$(command -v pg_restore)" "$root/pgpass"
fi
[ "$schema" = V11 ] && [ ! -e "$marker" ] && [ ! -L "$marker" ] || die 'Backup schema/marker mismatch; preserve all backups.'
# Ordinary authorization backups must never carry recoverable card ciphertext.
# The TOC is checked independently of dump options; a failed listing is fatal.
ordinary_archive() {
    pg_restore --list "$1" | awk '
        $4=="TABLE" && $5=="DATA" && $6=="chezhi_card_recovery" && $7=="sealed" { forbidden=1 }
        END { exit forbidden ? 1 : 0 }'
}
daily="$root/managed-daily"
mkdir -p -m 700 "$daily"
[ ! -L "$daily" ] && [ "$(stat -c %a "$daily")" = 700 ] || die 'Invalid daily backup directory.'
exec 9>"$daily/backup.lock"
flock -n 9 || die 'Managed backup already running.'
today="$(date -u +%F)"
[[ "$today" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die 'Invalid date.'
target="$daily/$today"
verify() {
    local dir="$1" item
    [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
    for item in database.dump SHA256SUMS NOTICE; do
        [ -f "$dir/$item" ] && [ ! -L "$dir/$item" ] || return 1
    done
    [ "$(cat "$dir/NOTICE")" = 'managed daily logical backup; not restore-verified' ] || return 1
    [[ "$(cat "$dir/SHA256SUMS")" =~ ^[0-9a-f]{64}\ \ database\.dump$ ]] || return 1
    (cd "$dir" && sha256sum -c --status SHA256SUMS) || return 1
    ordinary_archive "$dir/database.dump"
}
shopt -s nullglob
for dir in "$daily"/????-??-??; do
    if [ "$(basename "$dir")" \> "$today" ]; then die 'Clock moved backwards; preserve existing backups.'; fi
done
if [ -e "$target" ] || [ -L "$target" ]; then
    verify "$target" || die 'Existing daily backup failed verification; do not overwrite.'
    printf 'Daily backup already verified: %s\n' "$today"
else
    curl --noproxy '*' --fail --silent --show-error --max-time 5 \
        --cacert "$root/tls-cert" https://127.0.0.1:18443/readyz >/dev/null
    free="$(df -Pk "$daily" | awk 'END {print $4}')"
    [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -ge 1048576 ] || die 'Less than 1 GiB free; backup deferred.'
    for variable in $(compgen -v PG); do unset "$variable"; done
    export PGPASSFILE="$root/pgpass"
    work="$(mktemp -d "$daily/.partial.XXXXXXXX")"
    trap 'printf "Incomplete managed backup preserved: %s\n" "$work" >&2' EXIT
    pg_dump -w -h 127.0.0.1 -p 55439 -U chezhi_migrator -d chezhi \
        -Fc --no-owner --no-acl --exclude-table-data='chezhi_card_recovery.sealed' -f "$work/database.dump"
    ordinary_archive "$work/database.dump" || die 'Ordinary backup contains card recovery data.'
    pg_restore -f /dev/null "$work/database.dump"
    (cd "$work" && sha256sum database.dump > SHA256SUMS)
    printf '%s\n' 'managed daily logical backup; not restore-verified' > "$work/NOTICE"
    verify "$work" || die 'New backup verification failed.'
    [ ! -e "$target" ] && [ ! -L "$target" ] || die 'Backup target appeared.'
    mv -T -- "$work" "$target"
    trap - EXIT
    printf 'Daily backup created: %s\n' "$today"
fi
# Only complete daily managed archives, never manual or partial backups.
dirs=("$daily"/????-??-??)
for dir in "${dirs[@]}"; do
    [[ "$(basename "$dir")" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die 'Unexpected retention directory.'
    verify "$dir" || die 'Retention blocked by invalid backup; preserve all.'
    [ "$(find "$dir" -mindepth 1 -maxdepth 1 | wc -l)" -eq 3 ] || die 'Unexpected files; preserve all.'
done
while [ "${#dirs[@]}" -gt 7 ]; do
    dir="${dirs[0]}"
    rm -- "$dir/database.dump" "$dir/SHA256SUMS" "$dir/NOTICE"
    rmdir -- "$dir"
    dirs=("${dirs[@]:1}")
done
printf 'MANAGED_BACKUP_OK retained=%s\n' "${#dirs[@]}"
