#!/usr/bin/env bash
# Runs once when the Docker volume is first created. Mirrors the role layout
# of scripts/dev/wsl-postgres18-setup.sh: the superuser created by the image
# is backend_migrator (owner, DDL); backend_app is the API's role.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v app_pw="${APP_DB_PASSWORD}" <<'SQL'
SELECT format('CREATE ROLE backend_app LOGIN PASSWORD %L', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'backend_app') \gexec

SELECT 'CREATE DATABASE backend_test OWNER backend_migrator'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'backend_test') \gexec

REVOKE ALL ON DATABASE backend      FROM PUBLIC;
REVOKE ALL ON DATABASE backend_test FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE backend      TO backend_app;
GRANT CONNECT, TEMPORARY ON DATABASE backend_test TO backend_app;
SQL

for db in backend backend_test; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" \
    -c 'CREATE EXTENSION IF NOT EXISTS citext'
done
