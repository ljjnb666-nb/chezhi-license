#!/bin/bash
set -euo pipefail

if [[ ${M10_CONTAINER_FIXTURE:-} != 1 || $EUID -eq 0 ]]; then
    printf '%s\n' 'Use the disposable PostgreSQL fixture container.' >&2
    exit 2
fi

scope=$(mktemp -d)
cleanup() {
    status=$?
    if [ "$status" -ne 0 ] && [ -f "$scope/postgres.log" ]; then
        grep -E 'PANIC|terminated by signal|No space left|terminating any other|out of memory|could not write' "$scope/postgres.log" >&2 || true
    fi
    pg_ctl -D "$scope/pg" -m fast -w stop >/dev/null 2>&1 || true
}
trap cleanup EXIT
initdb -D "$scope/pg" -A trust --locale=C.UTF-8 --encoding=UTF8 >/dev/null
pg_ctl -D "$scope/pg" -l "$scope/postgres.log" -o "-h '' -k $scope" -w start >/dev/null
export PGHOST="$scope"
export PGDATABASE=chezhi_server_m12_projection
createdb "$PGDATABASE"
python3 /repo/migration/m12-projection/check_fixture.py
python3 /repo/migration/m12-projection/check_compatibility.py
