# Runbook: build, deploy, migrate, rotate

## Pipeline

`.github/workflows/ci.yml` runs on every push and pull request:

| Job | What it proves |
|---|---|
| checks | gofmt, `go vet`, `go mod tidy -diff`, `go mod verify`, sqlc output matches `db/queries` |
| lint | golangci-lint v2.16.0 (`.golangci.yml`: standard set + gosec, errorlint, bodyclose, noctx, sqlclosecheck, ...) |
| test | every test with `-race` against PostgreSQL 18.7 and Redis 7.4 service containers (integration, security, concurrency suites included), then migrations down to 0 and up again |
| vuln | govulncheck on the code and dependencies |
| image | builds the distroless image, Trivy scan (fails on fixable HIGH/CRITICAL), SPDX SBOM; on `main`: pushes to `ghcr.io/<owner>/<repo>`, signs it keylessly with cosign and attaches the SBOM as an attestation |

Every third-party action is pinned to a full commit SHA. To update one,
resolve the new tag to its commit (`git ls-remote https://github.com/OWNER/ACTION refs/tags/vX.Y.Z`)
and change both the SHA and the tag comment. Base images are pinned by
digest the same way (see the comments in `Dockerfile` and
`docker-compose.yml`).

## Deploy

`.github/workflows/deploy.yml` (manual: environment + image digest from a
green `ci` run on `main`):

1. **verify** — `cosign verify` checks the image was signed by this
   repository's `ci` workflow on `main`. Unsigned or foreign images stop
   here.
2. **migrate** — a separate job in the target GitHub environment (required
   reviewers, `MIGRATE_DATABASE_URL` secret) runs `/app/migrate up` from the
   same image with the migration role, then `status`. An advisory lock makes
   concurrent runs safe; `down` is refused in staging and production.
3. **rollout** — only after migrations succeed. The command is
   platform-specific (placeholder in the workflow).

Rules that make this safe:

- **Expand, then contract.** A migration must work with the code that is
  already running: add columns nullable or with defaults, backfill, deploy
  code that uses them, and drop old columns only in a later release.
- **Forward fixes in production.** A bad migration is fixed by a new
  migration, not by `down`.
- The API never migrates on start-up.

## Processes and probes

One image, three commands:

| Process | Command | Probes |
|---|---|---|
| API | `/app/api` (default) | liveness `GET /healthz`, readiness `GET /readyz` (PostgreSQL required; Redis reported, not gating) on 8080 |
| Worker | `/app/worker` | none over HTTP; restart on exit |
| Migrations | `/app/migrate up` | job; must exit 0 |

The image runs as uid 65532 with no shell. Metrics are on port 9090
(`HTTP_METRICS_PORT`), unauthenticated: expose them only to the monitoring
network. Set `OUTBOX_WORKER_IN_API=false` when running separate workers
(both may run; they coordinate through row leases).

## First administrator

Once per environment, after the first migration:

```bash
printf '%s\n' "$PASSWORD" | docker run --rm -i -e DATABASE_URL -e REDIS_URL -e APP_ENV ... \
  --entrypoint /app/admin IMAGE bootstrap-admin -email ops@example.com -name "Ops Admin" -password-stdin
```

It refuses when any super administrator exists. The new administrator signs
in and enrolls MFA before role or permission changes (they require it).

## Key rotation

**JWT signing key** (yearly, or at once if exposed):

1. `go run ./cmd/admin jwt-keygen -kid 2027-01` and store both files.
2. Deploy with the new public key added to `JWT_PUBLIC_KEYS_DIR`, signing
   still with the old key (every instance can verify both).
3. Switch `JWT_ACTIVE_KID` / `JWT_PRIVATE_KEY_PATH` to the new key.
4. After the refresh-token lifetime (30 days), remove the old public key.
   If the old key was exposed, remove it at once instead (everyone signs in
   again).

**Encryption key** (yearly): `go run ./cmd/admin enc-keygen -version N+1`,
add the file to `ENCRYPTION_KEYS_DIR` on every API and worker, then set
`ENCRYPTION_ACTIVE_KEY_VERSION=N+1`. Keep every older version: TOTP secrets
and queued e-mails sealed with it are opened with it.

**CSRF secret** (`COOKIE_CSRF_SECRET`): changing it invalidates web CSRF
tokens; web clients refresh once and get new ones.

## Load tests

`.github/workflows/load-test.yml` runs `tests/load/auth.js` (k6) on demand
against staging, with thresholds (p95 < 150 ms on `GET /v1/users/me`,
< 800 ms on sign-in, < 1% errors). On a machine without k6,
`go run ./tests/load/baseline` measures the read path the same way.
Baseline results: [docs/load-baseline.md](../load-baseline.md).
