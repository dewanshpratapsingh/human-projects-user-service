# Backend Implementation Plan — Staged

Go 1.27.4 · PostgreSQL 18.7 · Redis · chi · pgx/v5 · sqlc · goose · JWT (Ed25519) · Argon2id
Scope of v1: Users, Auth, RBAC (users → user_roles → roles → role_scopes → scopes), Admin APIs.
Rule: finish and verify each stage before starting the next. Commit at the end of every stage.

---

## Stage 0 — Prerequisites (local machine)
- Install Go 1.27.4, Docker Desktop, sqlc, goose, golangci-lint, govulncheck, k6.
- **Exit:** `go version`, `docker version`, `sqlc version`, `goose -version` all succeed.

## Stage 1 — Repository foundation
- `backend/` folder, `git init` (done), `go mod init`, `go` + `toolchain go1.27.4` directives.
- Folder skeleton: `cmd/{api,migrate,admin}`, `internal/...`, `db/{migrations,queries}`, `api/`, `tests/`, `deployments/`.
- `.gitignore`, `.env.example` (placeholders only), `Makefile` (run, build, lint, test, test-integration, migrate, sqlc), `README.md`, `docs/ARCHITECTURE.md` (full spec).
- **Exit:** `go build ./...` passes; first commit.

## Stage 2 — Contract, configuration, logging
- `api/openapi.yaml` (OpenAPI 3.1): every endpoint, DTOs, RFC 9457 error schema, stable error codes (`AUTH_*`, `RBAC_*`, `USER_*`).
- `platform/config`: typed env struct, validated at startup, fails on missing prod secrets.
- `platform/logger`: slog JSON, redaction of passwords/tokens/PII.
- **Exit:** config unit tests; OpenAPI lint passes.

## Stage 3 — Local infrastructure
- `docker-compose.yml`: PostgreSQL 18.7 and Redis, pinned tags/digests, healthchecks.
- `platform/database`: pgxpool, `WithTx(ctx, opts, fn)` (isolation option, panic-safe rollback, no nested tx, opt-in retry on serialization/deadlock).
- `platform/cache`: Redis client.
- **Exit:** compose up healthy; WithTx tests pass.

## Stage 4 — Database schema & migrations
- Separate DB roles: migration owner vs. app role (no DDL, no DELETE on audit/authz_control).
- Tables: `users`, `roles`, `scopes`, `role_scopes`, `user_roles`, `role_grantable_roles`, `auth_sessions`, `refresh_tokens` (composite FK to session+user), `email_verification_tokens`, `password_reset_tokens`, `user_mfa_factors`, `mfa_recovery_codes`, `audit_logs`, `authz_control` (singleton), `outbox_emails`, `idempotency_records`.
- Seeds: system roles, scope registry, role→scope, grantable roles, authz_control row.
- `cmd/migrate` wrapping goose.
- **Exit:** up/down/up from empty DB passes; constraint tests (dup email, soft-delete reuse, FKs).

## Stage 5 — Queries (sqlc)
- `db/queries/*.sql` for users, roles, scopes, sessions, refresh tokens, audit, outbox, idempotency.
- Keyset pagination query (`created_at DESC, id DESC`).
- **Exit:** `sqlc generate` + build pass; generated code committed, never hand-edited.

## Stage 6 — User repository & service (no HTTP yet)
- Create, get, update (row_version), soft delete, list with filters.
- Self vs. admin update DTOs; email normalization policy; restore-with-taken-email → conflict.
- **Exit:** integration tests against testcontainers PG.

## Stage 7 — Password security
- Argon2id, PHC encoding, benchmarked params, per-password salt, constant-time compare, dummy verify, hashing semaphore, 8–128 chars, rehash-on-login.
- **Exit:** unit tests + benchmark recorded.

## Stage 8 — JWT issuer/verifier & key rotation
- Access: `typ=at+jwt`, `aud=api`, claims `sub iss aud iat exp jti sid tv av`, 10 min.
- Refresh: `aud=refresh`, `purpose=refresh`, claims `sub iss aud iat exp jti sid fam tv`, ≤30 d.
- MFA challenge token: `aud=mfa`, ~5 min.
- EdDSA only, `kid`, current + previous keys, strict claim validation.
- **Exit:** JWT security tests (bad sig/alg/iss/aud/typ/purpose, unknown kid, old-key rotation, expiry).

## Stage 9 — Sessions & refresh rotation
- `auth_sessions` lifecycle (web/mobile).
- Rotation transaction with `SELECT … FOR UPDATE`; reuse → revoke family + session + audit atomically; commit before responding.
- **Exit:** rotation, reuse and concurrent-refresh tests.

## Stage 10 — Auth APIs
- `signup`, `signin`, `refresh`, `logout`, `logout-all`.
- Web: refresh in HttpOnly/Secure/SameSite=Lax cookie + signed double-submit CSRF + Origin check. Mobile: token in body.
- HTTP server: timeouts, max header bytes, graceful shutdown; router; problem+json responses.
- **Exit:** auth integration tests end-to-end.

## Stage 11 — Middleware chain & immediate revocation (tests first)
- Order: request ID → client IP (trusted proxies) → recovery → logging → tracing → security headers → CORS → body limit → rate limit → authn → authz.
- Authn: verify JWT → one PG query (status, tv, av, session) → scopes from Redis `authorization:{user_id}:{av}` (fallback to PG).
- Rate limiting: Redis distributed; local emergency limiter on Redis failure; auth endpoints fail closed when exhausted.
- **Exit:** revocation contract tests — role/scope removed → 403; session revoked, logout-all, disabled, deleted, password reset → 401.

## Stage 12 — Scope registry & RBAC policy
- Typed `Scope` constants + registry; test registry == seeded DB rows.
- Deny-by-default evaluator: scope → resource ownership → MFA condition. No wildcards.
- Authorization rechecked inside mutation transactions.
- **Exit:** full permission matrix test (user / admin / super_admin × each endpoint).

## Stage 13 — User self-service APIs
- `GET/PATCH/DELETE /v1/users/me`, `PUT /v1/users/me/password`, `GET/DELETE /v1/users/me/sessions[/{id}]`.
- **Exit:** ownership / IDOR tests; delete revokes everything.

## Stage 14 — Admin user APIs
- `GET /v1/admin/users` (keyset, default 20 / max 100, filters), `GET/PATCH/DELETE /v1/admin/users/{id}`.
- `ETag`/`If-Match` → 412 mismatch, 428 missing.
- **Exit:** admin authorization + concurrency-conflict tests.

## Stage 15 — Role management & delegation
- Roles CRUD, `PUT /roles/{id}/scopes`, `PUT /users/{id}/roles`, `GET /scopes`.
- `role_grantable_roles` delegation, no self-escalation, super_admin-only grants, system roles protected, MFA for privileged grants, last-super-admin lock via `authz_control FOR UPDATE`, bump `authorization_version` for all affected users in same tx (ordered locks).
- **Exit:** privilege-escalation and super-admin-invariant concurrency tests.

## Stage 16 — Audit logging
- Audit written in same tx as every mutation; field allowlist; `GET /v1/admin/audit-logs`.
- **Exit:** tests proving rollback removes audit row and secrets never appear.

## Stage 17 — Email verification, password reset, MFA
- Verify/resend email, forgot/reset password (hashed single-use tokens, reset revokes all sessions).
- TOTP enrollment → activate → recovery codes (hashed) → rotate → disable with recent re-auth; activating MFA revokes the user's other sessions (the RBAC MFA condition relies on it); disabling MFA is refused while the user holds a privileged role; AES-GCM versioned keys outside PG; reused time-step rejected; `mfa/verify` at signin.
- **Exit:** end-to-end flows + MFA security tests.

## Stage 18 — Outbox worker & idempotency
- Outbox: `FOR UPDATE SKIP LOCKED`, lease, exponential backoff, max attempts → dead letter, dedup key, encrypted payload.
- `Idempotency-Key` on signup / forgot-password / resend-verification; different body → 409.
- **Exit:** retry, crash-recovery and dedup tests.

## Stage 19 — Observability
- OpenTelemetry tracing (HTTP + DB, no SQL params), Prometheus metrics with bounded labels.
- `/healthz` (process), `/readyz` (PG gating, Redis reported), `/metrics`.
- **Exit:** metrics/trace assertions; outage behaviour tests.

## Stage 20 — CI/CD & production readiness
- GitHub Actions (SHA-pinned): fmt, vet, lint, unit, race, integration, security, govulncheck, build, image scan, SBOM, signed image.
- Distroless multi-stage Dockerfile, non-root.
- `cmd/admin bootstrap-admin` (one-time, secure prompt, audited).
- Migrations as a separate deploy job; backups + PITR + restore drill runbook; k6 load tests.
- **Exit:** green pipeline, load test baseline, restore drill documented.
