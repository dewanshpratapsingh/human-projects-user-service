# Runbook: backups, point-in-time recovery and restore drills

PostgreSQL is the only system of record. Redis holds nothing that cannot
be rebuilt (scope cache, rate-limit counters), so it is not backed up.

## Targets

| | Target | How |
|---|---|---|
| RPO (data loss) | ≤ 5 minutes | continuous WAL archiving |
| RTO (time to restore) | ≤ 1 hour for the first 50 GB | base backup + WAL replay |
| Retention | 30 days of PITR, 12 monthly logical backups | object storage with versioning and object lock |
| Drill | monthly, and after every major PostgreSQL upgrade | `scripts/ops/restore-drill.sh` + PITR drill below |

## What to back up

1. **The database**, continuously: base backups plus WAL archive (physical),
   and a daily logical dump (`pg_dump --format=custom`) for portability and
   single-table recovery.
2. **Keys, outside the database** (they are *not* in any database backup):
   - JWT signing keys (`JWT_PRIVATE_KEY_PATH`, `JWT_PUBLIC_KEYS_DIR`): losing
     them only signs everyone out.
   - Encryption keys (`ENCRYPTION_KEYS_DIR`, every `v<N>.key` ever active):
     **losing one makes the TOTP secrets and pending outbox e-mails sealed
     with it unreadable** — users would have to re-enroll MFA with recovery
     codes. Keep them in the secret manager with versioning; never delete an
     old version while data sealed with it exists.
3. **Configuration**: the environment's secret-manager entries.

## Managed PostgreSQL (recommended)

Use the provider's continuous backup with PITR (AWS RDS/Aurora, Cloud SQL,
Azure Flexible Server, Crunchy Bridge, ...): enable it, set retention to 30
days, enable deletion protection, and copy snapshots to a second region.
Restores always go to a **new** instance; the application is pointed at it
by changing `DATABASE_URL` / `MIGRATE_DATABASE_URL`.

## Self-managed PostgreSQL

Use pgBackRest (or WAL-G) with an object-storage repository:

```ini
# postgresql.conf
archive_mode = on
archive_command = 'pgbackrest --stanza=backend archive-push %p'
wal_level = replica
```

```bash
pgbackrest --stanza=backend --type=full backup     # weekly
pgbackrest --stanza=backend --type=diff backup     # daily
pgbackrest --stanza=backend info                   # check: last backup, WAL range
```

Alert when the newest backup is older than 26 hours or WAL archiving fails
(`pg_stat_archiver.failed_count` increasing).

## Restore procedures

### A. Point-in-time recovery (bad migration, accidental mass update)

1. Stop writers: scale the API and worker to zero, so nothing writes to
   the old primary.
2. Find the target time from the audit log or application logs (UTC),
   just before the incident.
3. Restore to a **new** server:
   ```bash
   pgbackrest --stanza=backend --type=time --target="2026-12-21 14:03:00+00" \
     --target-action=promote restore
   ```
   (managed: "restore to point in time" into a new instance).
4. Verify before switching (section **Verify**).
5. Point `DATABASE_URL` and `MIGRATE_DATABASE_URL` at the new server, run
   `migrate status` (the schema version must match the deployed image, or
   deploy the image matching it), then scale the API and worker back up.
6. Everything written after the target time is lost; e-mails in the outbox
   after it may be sent again or not at all. Record both in the incident.

### B. Full loss of the primary

Same as A without a target time (latest recoverable point).

### C. Single table or rows

Restore the daily logical dump into a scratch database
(`pg_restore --dbname=scratch backup.dump`), then copy the needed rows with
`\copy` / `INSERT ... SELECT` through a reviewed script. Never restore
`audit_logs` over live data: it is append-only by design.

### Verify (every restore)

- `goose_db_version` maximum equals the source's (or the expected one).
- Row counts of the main tables are plausible (users, auth_sessions,
  audit_logs, outbox_emails).
- System roles (3) and the `authz_control` row exist; the
  `audit_logs_append_only` trigger exists.
- With the API pointed at it: `/readyz` is 200 and a sign-in works.
- Sessions: everyone may need to sign in again if the restore point is
  older than their refresh token rotation — expected.

`scripts/ops/restore-drill.sh` automates the first three checks for a
logical backup.

## Drills

Run monthly, and record the result here.

**Logical drill** (any environment):

```bash
PG_BIN=/usr/lib/postgresql/18/bin SOURCE_URL='postgres://owner@host:5432/backend' scripts/ops/restore-drill.sh
```

It dumps, restores into a scratch database on the same server, checks
migration version, row counts of every table, seeded roles, the control row
and the audit trigger, and drops the scratch database. The role needs to
own the source and be allowed to `CREATE DATABASE` (on a dedicated restore
server, not the production migration role).

**PITR drill** (staging, quarterly): write a marker row, note the time,
delete it, restore to the noted time into a new instance (procedure A), and
confirm the marker is back. Record the time taken against the RTO.

### Drill log

| Date (UTC) | Environment | Kind | Result | Duration | Notes |
|---|---|---|---|---|---|
| 2026-12-21 20:35 | development (WSL, PostgreSQL 18.7) | logical (`restore-drill.sh`) | passed: migration version 9 = 9, row counts equal in all 17 tables, system roles, `authz_control` and audit trigger present | backup 0 s (60 KB), restore 1 s | First drill. Run as the `postgres` superuser over the local socket, because the migration role cannot create databases (as intended). Two script bugs found and fixed: URL handling for socket paths, and quoting in the row-count query. The PITR drill is still to be done on staging. |
