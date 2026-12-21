#!/usr/bin/env bash
# CI: create the app role and test database like
# deployments/docker/postgres/init/01-roles.sh, then migrate backend_test.
# Expects PGHOST/PGPORT/PGUSER/PGPASSWORD for the migrator (superuser in
# the service container) and APP_DB_PASSWORD.
set -euo pipefail

psql -v ON_ERROR_STOP=1 -d postgres -v app_pw="${APP_DB_PASSWORD}" <<'SQL'
SELECT format('CREATE ROLE backend_app LOGIN PASSWORD %L', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'backend_app') \gexec
SELECT 'CREATE DATABASE backend_test OWNER backend_migrator'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'backend_test') \gexec
REVOKE ALL ON DATABASE backend_test FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE backend_test TO backend_app;
SQL
psql -v ON_ERROR_STOP=1 -d backend_test -c 'CREATE EXTENSION IF NOT EXISTS citext'

MIGRATE_DATABASE_URL="postgres://${PGUSER}:${PGPASSWORD}@${PGHOST}:${PGPORT}/backend_test?sslmode=disable" \
APP_DB_ROLE=backend_app APP_ENV=test \
  go run ./cmd/migrate up
