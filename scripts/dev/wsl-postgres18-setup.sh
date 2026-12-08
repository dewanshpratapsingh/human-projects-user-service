#!/usr/bin/env bash
# Local development setup for WSL (Ubuntu 24.04).
#
# - Installs PostgreSQL 18 from the official PostgreSQL apt repository,
#   next to any existing clusters (your PostgreSQL 16 on 5432 is untouched).
# - Creates dev roles and databases:
#     backend_migrator  owns the databases, runs migrations (DDL)
#     backend_app       the API's role: connect + temp only until Stage 4 grants
#     databases         backend, backend_test
# - Generates random passwords and writes them to the repo's .env
#   (git-ignored). If .env already exists, writes .env.wsl-generated instead.
#
# Run from Windows:
#   wsl -d Ubuntu-24.04 -- sudo bash /mnt/c/projects/backend/scripts/dev/wsl-postgres18-setup.sh
#
# Safe to re-run: it re-uses the cluster and resets the two role passwords.

set -euo pipefail

PG_MAJOR=18
WANT_PORT=5433
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd /tmp  # avoid "could not change directory" warnings from sudo -u postgres

if [[ ${EUID} -ne 0 ]]; then
  echo "error: run with sudo" >&2
  exit 1
fi

log() { printf '\n==> %s\n' "$*"; }

# 1. Official PostgreSQL apt repository (postgresql-common ships the helper).
if ! apt-cache policy "postgresql-${PG_MAJOR}" 2>/dev/null | grep -q 'apt.postgresql.org'; then
  log "Adding the apt.postgresql.org repository"
  apt-get update -q
  apt-get install -y -q postgresql-common ca-certificates
  /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
fi

# 2. Install PostgreSQL 18.
if [[ ! -x "/usr/lib/postgresql/${PG_MAJOR}/bin/postgres" ]]; then
  log "Installing postgresql-${PG_MAJOR}"
  apt-get install -y -q "postgresql-${PG_MAJOR}"
fi

# 3. Make sure a running 18/main cluster exists.
if ! pg_lsclusters -h | awk -v v="${PG_MAJOR}" '$1==v && $2=="main"' | grep -q .; then
  log "Creating cluster ${PG_MAJOR}/main on port ${WANT_PORT}"
  pg_createcluster "${PG_MAJOR}" main --port "${WANT_PORT}" --start
fi
pg_ctlcluster "${PG_MAJOR}" main start 2>/dev/null || true
PORT="$(pg_lsclusters -h | awk -v v="${PG_MAJOR}" '$1==v && $2=="main" {print $3}')"
VERSION="$(sudo -u postgres psql -p "${PORT}" -Atc 'SHOW server_version')"
log "PostgreSQL ${VERSION} running on port ${PORT}"

# 4. Roles and databases.
MIGRATOR_PW="$(openssl rand -hex 24)"
APP_PW="$(openssl rand -hex 24)"

log "Creating roles and databases"
sudo -u postgres psql -p "${PORT}" -v ON_ERROR_STOP=1 -q \
  -v migrator_pw="${MIGRATOR_PW}" -v app_pw="${APP_PW}" <<'SQL'
SELECT format('CREATE ROLE backend_migrator LOGIN PASSWORD %L', :'migrator_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'backend_migrator') \gexec
SELECT format('CREATE ROLE backend_app LOGIN PASSWORD %L', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'backend_app') \gexec

ALTER ROLE backend_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'migrator_pw';
ALTER ROLE backend_app      WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';

SELECT 'CREATE DATABASE backend OWNER backend_migrator'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'backend') \gexec
SELECT 'CREATE DATABASE backend_test OWNER backend_migrator'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'backend_test') \gexec

REVOKE ALL ON DATABASE backend      FROM PUBLIC;
REVOKE ALL ON DATABASE backend_test FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE backend      TO backend_app;
GRANT CONNECT, TEMPORARY ON DATABASE backend_test TO backend_app;
SQL

# Extensions need superuser; create them now so migrations don't have to.
for db in backend backend_test; do
  sudo -u postgres psql -p "${PORT}" -d "${db}" -v ON_ERROR_STOP=1 -q \
    -c 'CREATE EXTENSION IF NOT EXISTS citext'
done

# 5. Write connection settings.
TARGET="${REPO_DIR}/.env"
[[ -e "${TARGET}" ]] && TARGET="${REPO_DIR}/.env.wsl-generated"

APP_URL="postgres://backend_app:${APP_PW}@localhost:${PORT}/backend?sslmode=disable"
MIG_URL="postgres://backend_migrator:${MIGRATOR_PW}@localhost:${PORT}/backend?sslmode=disable"
TEST_APP_URL="postgres://backend_app:${APP_PW}@localhost:${PORT}/backend_test?sslmode=disable"
TEST_MIG_URL="postgres://backend_migrator:${MIGRATOR_PW}@localhost:${PORT}/backend_test?sslmode=disable"

sed \
  -e "s|^DATABASE_URL=.*|DATABASE_URL=${APP_URL}|" \
  -e "s|^MIGRATE_DATABASE_URL=.*|MIGRATE_DATABASE_URL=${MIG_URL}|" \
  "${REPO_DIR}/.env.example" > "${TARGET}"
cat >> "${TARGET}" <<EOF

# Used by go test (integration tests skip when unset).
TEST_DATABASE_URL=${TEST_APP_URL}
TEST_MIGRATE_DATABASE_URL=${TEST_MIG_URL}
TEST_REDIS_URL=redis://localhost:6379/15
EOF
chmod 600 "${TARGET}" 2>/dev/null || true

log "Done. Connection settings written to ${TARGET#"${REPO_DIR}/"} (passwords not printed)."
if [[ "${TARGET}" != "${REPO_DIR}/.env" ]]; then
  echo "    .env already existed: copy the DATABASE_URL / TEST_* lines from .env.wsl-generated into it."
fi
