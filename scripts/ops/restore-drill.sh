#!/usr/bin/env bash
# Restore drill: back up SOURCE_URL with pg_dump, restore it into a new
# scratch database on the same server, and prove the copy is usable:
# same migration version, same tables, same row counts, roles' grants in
# place. The scratch database is dropped at the end.
#
#   SOURCE_URL=postgres://backend_migrator:...@host:5432/backend scripts/ops/restore-drill.sh
#
# Needs pg_dump, pg_restore and psql of the server's major version, and a
# role that owns the source and may CREATE DATABASE.
set -euo pipefail
# PG_BIN: directory of client tools matching the server (e.g. /usr/lib/postgresql/18/bin).
if [ -n "${PG_BIN:-}" ]; then PATH="$PG_BIN:$PATH"; fi

: "${SOURCE_URL:?set SOURCE_URL to the database to back up (owner role)}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SCRATCH="restore_drill_${STAMP,,}"
WORK="$(mktemp -d)"
DUMP="$WORK/backup.dump"
# Split off the query first: it may itself contain "/" (host=/var/run/...).
BASE="${SOURCE_URL%%\?*}"
QUERY=""
case "$SOURCE_URL" in *\?*) QUERY="?${SOURCE_URL#*\?}";; esac
TARGET_URL="${BASE%/*}/${SCRATCH}${QUERY}"
ADMIN_URL="${BASE%/*}/postgres${QUERY}"

cleanup() {
  psql -q "$ADMIN_URL" -c "DROP DATABASE IF EXISTS \"$SCRATCH\"" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

t0=$(date +%s)
echo "1. backup     pg_dump --format=custom"
pg_dump --format=custom --no-owner --file="$DUMP" "$SOURCE_URL"
echo "   size $(du -h "$DUMP" | cut -f1), $(( $(date +%s) - t0 ))s"

t1=$(date +%s)
echo "2. restore    into scratch database $SCRATCH"
psql -q -v ON_ERROR_STOP=1 "$ADMIN_URL" -c "CREATE DATABASE \"$SCRATCH\""
pg_restore --exit-on-error --no-owner --dbname="$TARGET_URL" "$DUMP"
echo "   $(( $(date +%s) - t1 ))s"

echo "3. verify"
q() { psql -At -v ON_ERROR_STOP=1 "$1" -c "$2"; }
src_ver=$(q "$SOURCE_URL" "SELECT max(version_id) FROM goose_db_version WHERE is_applied")
dst_ver=$(q "$TARGET_URL" "SELECT max(version_id) FROM goose_db_version WHERE is_applied")
echo "   migration version: source $src_ver, restored $dst_ver"
[ "$src_ver" = "$dst_ver" ] || { echo "FAIL: migration version differs"; exit 1; }

# Exact row count of every table in public, as "table=count ...".
counts="SELECT string_agg(t || '=' || n, ' ' ORDER BY t) FROM (
  SELECT relname AS t, (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', schemaname, relname), false, true, '')))[1]::text::bigint AS n
  FROM pg_stat_user_tables WHERE schemaname = 'public') s"
src_counts=$(q "$SOURCE_URL" "$counts")
dst_counts=$(q "$TARGET_URL" "$counts")
echo "   row counts:   $dst_counts"
[ "$src_counts" = "$dst_counts" ] || { echo "FAIL: row counts differ"; echo "   source:      $src_counts"; exit 1; }

# The seeded RBAC rows and the singleton control row must be present.
[ "$(q "$TARGET_URL" "SELECT count(*) FROM roles WHERE is_system")" = "3" ] || { echo "FAIL: system roles missing"; exit 1; }
[ "$(q "$TARGET_URL" "SELECT count(*) FROM authz_control")" = "1" ] || { echo "FAIL: authz_control missing"; exit 1; }
# Triggers survived (append-only audit log).
[ "$(q "$TARGET_URL" "SELECT count(*) FROM pg_trigger WHERE tgname = 'audit_logs_append_only'")" = "1" ] || { echo "FAIL: audit trigger missing"; exit 1; }
echo "   system roles, authz_control, audit trigger: present"
echo "OK: restore drill passed in $(( $(date +%s) - t0 ))s ($STAMP)"
