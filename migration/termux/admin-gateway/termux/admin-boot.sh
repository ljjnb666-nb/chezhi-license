#!/data/data/com.termux/files/usr/bin/bash
set -eu
umask 077
export PATH="${BASH%/*}:/system/bin"
base="$HOME/.chezhi-admin-gateway"
[[ -d "$base" && ! -L "$base" && ! -e "$base/disabled" ]] || exit 0
{
  printf '%s ADMIN_BOOT_START\n' "$(date -u +%FT%TZ)"
  if "$BASH" "$base/adminctl" start; then
    printf '%s ADMIN_BOOT_READY\n' "$(date -u +%FT%TZ)"
  else
    status=$?
    printf '%s ADMIN_BOOT_FAILED exit=%s\n' "$(date -u +%FT%TZ)" "$status"
    exit "$status"
  fi
} >> "$base/boot.log" 2>&1
