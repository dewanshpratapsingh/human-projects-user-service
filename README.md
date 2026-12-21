# backend

Go + PostgreSQL backend: users, authentication (JWT, Ed25519) and RBAC (roles × scopes), built as a modular monolith.

- Architecture and security decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Staged implementation plan: [docs/PLAN.md](docs/PLAN.md)

## Requirements

| Tool | Version |
|---|---|
| Go | 1.27.5 (pinned in `go.mod`; older local installs fetch it automatically) |
| PostgreSQL | 18.7 |
| Redis | pinned in `docker-compose.yml` (Stage 3) |
| Docker | for local infra and integration tests |
| sqlc, goose, golangci-lint, govulncheck | installed with `go install` |

## Layout

```
cmd/api        HTTP API server
cmd/worker     outbox e-mail delivery and periodic clean-up
cmd/migrate    schema migrations (separate deploy step)
cmd/admin      privileged ops: bootstrap-admin, key tools
internal/      platform, middleware and domain modules (auth, user, rbac, audit, mfa, outbox, idempotency)
db/            migrations and sqlc queries
api/           OpenAPI 3.1 contract
tests/         integration, security, concurrency suites
```

## Common commands

With GNU make: `make help`. Without make (e.g. Windows):

```powershell
go build ./...
go vet ./...
go test ./...
go run ./cmd/api
```

## Configuration

Copy `.env.example` to `.env` for local development. Never commit `.env` or key files.

## Local database (Windows + WSL)

```powershell
# once: PostgreSQL 18 on port 5433, roles, databases, .env with generated passwords
wsl -d Ubuntu-24.04 -- sudo bash /mnt/c/projects/backend/scripts/dev/wsl-postgres18-setup.sh

go run ./cmd/migrate up        # apply migrations to the dev database
go run ./cmd/migrate status
```

Tests that need PostgreSQL or Redis read `TEST_*` from `.env` and skip when it is missing.

## JWT signing keys

```powershell
go run ./cmd/admin jwt-keygen -kid dev-1     # writes keys/private and keys/public (git-ignored)
```

Then set `JWT_ACTIVE_KID`, `JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEYS_DIR` as printed. Without them, development uses a throwaway key and logs a warning; staging and production refuse to start. Rotation procedure: `docs/ARCHITECTURE.md` §5.

## Queries (sqlc)

SQL lives in `db/queries/*.sql`; Go code is generated into `internal/store` and never edited by hand. sqlc is pinned in `go.mod` as a tool and needs a C compiler, so on Windows run it in WSL:

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/dev/sqlc.sh generate
```

On Linux, macOS or CI: `go tool sqlc generate`.

## Production

- Container image: `Dockerfile` (distroless, non-root; `/app/api`, `/app/worker`, `/app/migrate`, `/app/admin`).
- CI/CD: `.github/workflows/` — `ci` (checks, lint, race tests against real PostgreSQL/Redis, govulncheck, image scan, SBOM, signing), `deploy` (signature check, migrations job, rollout), `load-test` (k6).
- First administrator: `go run ./cmd/admin bootstrap-admin -email you@example.com -name "You"`.
- Runbooks: [deploy, migrations, key rotation](docs/runbooks/deploy.md), [backups and restore](docs/runbooks/backup-restore.md); load baseline in [docs/load-baseline.md](docs/load-baseline.md).
