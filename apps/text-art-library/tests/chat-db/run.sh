#!/usr/bin/env bash
# Runs the chat database tests against a throwaway database on any Postgres 15+.
# Needs a superuser connection, e.g.:
#   PGHOST=127.0.0.1 PGPORT=55432 PGUSER=postgres tests/chat-db/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
app="$(cd "$here/../.." && pwd)"
db="frostline_chat_test_$$"
createdb "$db"
trap 'dropdb --if-exists "$db" >/dev/null 2>&1 || true' EXIT
run() { psql -X -q -v ON_ERROR_STOP=1 -d "$db" -f "$1"; }
run "$here/prelude.sql"
for m in "$app"/supabase/migrations/*.sql; do run "$m"; done
run "$here/test.sql"
