# backend

Go + PostgreSQL backend: users, authentication (JWT, Ed25519) and RBAC (roles × scopes), built as a modular monolith.

- Architecture and security decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Staged implementation plan: [docs/PLAN.md](docs/PLAN.md)

## Requirements

| Tool | Version |
|---|---|
| Go | 1.27.4 (pinned in `go.mod`) |
| PostgreSQL | 18.7 |
| Redis | pinned in `docker-compose.yml` (Stage 3) |
| Docker | for local infra and integration tests |
| sqlc, goose, golangci-lint, govulncheck | installed with `go install` |

## Layout

```
cmd/api        HTTP API server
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
