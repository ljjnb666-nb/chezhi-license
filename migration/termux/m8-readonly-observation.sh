#!/usr/bin/env bash
# M8.2 read-only evidence collection for the known M4 phone fixture.
# No service control, database writes, file creation, package installation,
# credential printing or remote delivery. Missing observations are UNKNOWN.
set -u
export LC_ALL=C
case "${HOME:-}" in /data/data/com.termux/files/home|/data/user/0/com.termux/files/home) ;; *) echo 'Use Termux private home'; exit 2;; esac
root="$HOME/.chezhi-license-staging"
ctl="$root/managed-v1"
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %a "$root")" = 700 ] || { echo 'Invalid staging root'; exit 2; }
printf 'M8_2_OBSERVED_UTC=%s\n' "$(date -u +%FT%TZ)"
boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
if [[ "$boot" =~ ^[0-9a-fA-F-]{36}$ ]]; then printf 'BOOT_ID=%s\n' "$boot"; else echo 'BOOT_ID=UNKNOWN'; fi
awk '{print "KERNEL_UPTIME_SECONDS=" $1}' /proc/uptime 2>/dev/null || echo 'KERNEL_UPTIME_SECONDS=UNKNOWN'
entry="$(cat "$ctl/boot-attempt" 2>/dev/null || true)"
if [[ "$entry" =~ ^BOOT_ENTRY_STARTED\ [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then printf '%s\n' "$entry"; else echo 'BOOT_ENTRY=UNKNOWN'; fi
for pair in controller:9262 server:9294 postgres:9374; do
    label="${pair%%:*}"
    pid="${pair##*:}"
    ticks="$(awk '{sub(/^.*\) /,""); print $20}' "/proc/$pid/stat" 2>/dev/null || true)"
    if [[ "$ticks" =~ ^[0-9]+$ ]]; then
        printf 'PROCESS=%s PID=%s START_TICKS=%s\n' "$label" "$pid" "$ticks"
        awk -v n="$label" '/^VmRSS:/ {print "RSS_KIB_" n "=" $2}' "/proc/$pid/status" 2>/dev/null || true
    else
        printf 'PROCESS=%s PID=%s START_TICKS=UNKNOWN\n' "$label" "$pid"
    fi
done
if command -v sv >/dev/null 2>&1; then
    for name in service backup health; do
        # sv status includes process IDs and uptime, not command arguments.
        sv status "$ctl/$name" 2>/dev/null || printf 'SUPERVISOR_%s=UNKNOWN\n' "$name"
    done
fi
if [ -f "$root/tls-cert" ] && [ ! -L "$root/tls-cert" ]; then
    code="$(curl --noproxy '*' --silent --show-error --max-time 5 --cacert "$root/tls-cert" -o /dev/null -w '%{http_code}' https://127.0.0.1:18443/readyz 2>/dev/null)" && printf 'TRUSTED_READINESS_HTTP=%s\n' "$code" || echo 'TRUSTED_READINESS_HTTP=UNKNOWN_OR_FAILED'
    openssl x509 -in "$root/tls-cert" -noout -enddate 2>/dev/null || echo 'TLS_EXPIRY=UNKNOWN'
else
    echo 'TRUSTED_READINESS_HTTP=UNKNOWN'
fi
df -Pk "$root" | awk 'END {print "FREE_KIB=" $4}'
backup="$root/backups/backup.uYfuIyuH"
if [ -d "$backup" ] && [ ! -L "$backup" ] && [ -f "$backup/database.dump" ] && [ ! -L "$backup/database.dump" ] && [ -f "$backup/SHA256SUMS" ] && [ ! -L "$backup/SHA256SUMS" ]; then
    expected="$(awk 'NF==2 && $2=="database.dump" {print $1}' "$backup/SHA256SUMS")"
    actual="$(sha256sum "$backup/database.dump" | awk '{print $1}')"
    if [[ "$expected" =~ ^[0-9a-f]{64}$ ]] && [ "$actual" = "$expected" ]; then
        echo 'KNOWN_BACKUP_DIGEST=MATCH'
        if pg_restore --list "$backup/database.dump" >/dev/null 2>&1; then echo 'KNOWN_BACKUP_LISTABLE=YES'; else echo 'KNOWN_BACKUP_LISTABLE=UNKNOWN_OR_FAILED'; fi
    else
        echo 'KNOWN_BACKUP_DIGEST=MISMATCH_OR_UNKNOWN'
    fi
else
    echo 'KNOWN_BACKUP=UNKNOWN'
fi
printf 'M8_2_END_UTC=%s\n' "$(date -u +%FT%TZ)"
echo 'OBSERVATION_ONLY: compare boot ID and start ticks with prior evidence; not continuity, recovery, or 24/72-hour certification.'
