#!/usr/bin/env bash
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd -P)"
scope="$(mktemp -d)"
trap 'rm -rf -- "$scope"' EXIT
export HOME="$scope/home"
export FIXTURE="$scope"
base="$HOME/.chezhi-admin-gateway"
mkdir -p "$base/services/"{gateway,connector}/supervise "$scope/bin"
mkfifo "$base/services/"{gateway,connector}/supervise/control
cat > "$scope/bin/runsvdir" <<'EOF'
#!/usr/bin/env bash
sleep 2
touch "$FIXTURE/supervised"
EOF
cat > "$scope/bin/sv" <<'EOF'
#!/usr/bin/env bash
if [[ ! -e "$FIXTURE/supervised" ]]; then
  [[ "$1" == status ]] || echo premature >> "$FIXTURE/events"
  exit 1
fi
if [[ "$1" != status ]]; then printf '%s\n' "$3 ${4##*/}" >> "$FIXTURE/events"; fi
EOF
cat > "$scope/bin/curl" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == --noproxy && "$2" == '*' ]] || exit 2
[[ " $* " == *' --cacert '* ]] || exit 2
[[ "$(tail -n 1 "$FIXTURE/events")" == 'up gateway' ]] || exit 2
printf 403
EOF
chmod 700 "$scope/bin/"*
export PATH="$scope/bin:$PATH"
bash "$here/adminctl" start
diff -u <(printf 'up gateway\nup connector\n') "$FIXTURE/events"
touch "$base/disabled"
if bash "$here/adminctl" start; then
  echo 'Disabled gateway restarted' >&2
  exit 1
fi
diff -u <(printf 'up gateway\nup connector\n') "$FIXTURE/events"
