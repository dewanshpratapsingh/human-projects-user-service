# Architecture

Source of truth for design and security decisions. Changes to anything here need a reviewed PR that updates this file.

## 1. Goals and confirmed decisions

Secure, maintainable backend that can later add modules (organizations, projects, payments, notifications) without redesigning auth or RBAC.

| Decision | Value |
|---|---|
| Architecture | Modular monolith, handler → service → repository |
| Clients | Web and mobile |
| Authentication | JWT access + refresh tokens, Ed25519 (EdDSA) |
| Authorization | RBAC, many roles per user, scopes per module |
| Revocation | Immediate (see §5) |
| Database | PostgreSQL 18.7 (authoritative) |
| Cache / rate limit | Redis (never authoritative) |

## 2. Stack

Go 1.27.5 · chi/v5 · pgx/v5 · sqlc · goose · golang-jwt/jwt/v5 · Argon2id · go-playground/validator/v10 · caarlos0/env · log/slog · OpenTelemetry · Prometheus · OpenAPI 3.1 · go-redis/v9 · testcontainers-go · k6 · golangci-lint · govulncheck · Docker (multi-stage, distroless) · GitHub Actions.

Version policy: pin exact patch versions (go.mod, CI, image digests). No floating tags, no prerelease majors. Recheck security patches before each release.

## 3. Code rules

1. Handlers never execute SQL.
2. Services never see HTTP request/response types.
3. Repositories contain no business authorization rules.
4. All SQL lives in `db/queries`; generated sqlc code is never edited.
5. Interfaces only where there is a real abstraction or test seam.
6. Multi-table business operations run in one transaction.
7. Modules do not import each other's internals arbitrarily.
8. Audit records are written in the same transaction as the mutation they describe.

`database.WithTx(ctx, opts, fn)`: commit/rollback, context cancellation, panic-safe rollback, error propagation, explicit isolation level, no nested transactions (pass the tx-bound querier), retry only on serialization/deadlock errors when the caller opts in.

## 4. Data model

```
users ──< user_roles >── roles ──< role_scopes >── scopes
  │                        └──< role_grantable_roles (delegation policy)
  ├──< auth_sessions ──< refresh_tokens
  ├──< user_mfa_factors ──< mfa_recovery_codes
  ├──< email_verification_tokens / password_reset_tokens
  └──< audit_logs (actor)
authz_control (singleton lock) · outbox_emails · idempotency_records
```

Key rules:
- `users`: `CITEXT` email, partial unique index on email where `deleted_at IS NULL`, soft delete, status `active|disabled`, `token_version`, `authorization_version`, `row_version`, all `TIMESTAMPTZ` (UTC). UUIDv7 IDs generated in the application.
- Three different counters, never interchangeable:
  - `token_version` — invalidates authentication (sessions/tokens).
  - `authorization_version` — invalidates cached/issued authorization state.
  - `row_version` — optimistic concurrency for API updates (ETag).
- `scopes` are named `module:action[:self]` and only registered scopes are assignable. No wildcards.
- `auth_sessions` has `UNIQUE(id, user_id)`; `refresh_tokens(session_id, user_id)` references it, so a token can never point at another user's session.
- Refresh tokens store a cryptographically random `jti`, never the token itself. Verification/reset tokens and recovery codes are stored hashed.
- `authz_control` is a constrained singleton row inserted by migration; the app role cannot delete it.
- Audit logs are append-only, use a field allowlist for before/after state, and never contain password hashes, JWTs, refresh tokens, MFA secrets, recovery codes or reset tokens. Audit history is never cascade-deleted.
- Restoring a soft-deleted user whose email is now taken returns a conflict.
- Expired tokens, sessions and idempotency records are cleaned up by a scheduled job.
- Migrations: goose, up/down tested in CI, forward-only fixes in production, expand-and-contract for rolling deploys, separate migration and app DB roles, run as a separate deploy step.

## 5. Tokens and immediate revocation

| | Access | Refresh |
|---|---|---|
| Header | `alg=EdDSA`, `kid`, `typ=at+jwt` | `alg=EdDSA`, `kid`, `typ=JWT` |
| Claims | `sub iss aud=api iat exp jti sid tv av` | `sub iss aud=refresh iat exp jti sid fam tv purpose=refresh` |
| Lifetime | 10 minutes | up to 30 days |

- Strict validation: expected algorithm only, exact `iss`/`aud`/`typ`/purpose, unknown claims rejected, keys selected by `kid` (current + previous until old tokens expire).
- Header: only `alg`, `kid` and `typ` are accepted (no `jku`, `jwk`, `x5u`, `crit`, ...). Claims: exactly the listed set; unknown claims (including `nbf` or any permission data) fail verification. A token's `exp - iat` may not exceed the configured lifetime for its type.
- Key rotation, without downtime or forced sign-outs:
  1. `go run ./cmd/admin jwt-keygen -kid <new>` (private key 0600; never committed).
  2. Deploy the new public key into every instance's `JWT_PUBLIC_KEYS_DIR`.
  3. Switch `JWT_ACTIVE_KID` and `JWT_PRIVATE_KEY_PATH` to the new key and deploy.
  4. Remove the old public key once `JWT_REFRESH_TTL` has passed (refresh tokens signed with it stay valid until then).

  Emergency (key compromise): remove the old public key immediately; every token signed with it fails and users sign in again.
- No scopes in JWTs. MFA challenge tokens use audience `mfa`, live ~5 minutes and are never accepted as access tokens.

Every authenticated request:
1. Verify signature, algorithm, issuer, audience, expiry.
2. One query on the PostgreSQL primary: user status, `token_version`, `authorization_version`, session revoked/expired.
3. Reject on any mismatch.
4. Load scopes from Redis `authorization:{user_id}:{av}` only after the DB check; on miss or Redis outage resolve from committed DB state and cache under the exact version with a bounded TTL.
5. Evaluate the required scope, then resource ownership, then extra conditions (MFA).

Sensitive writes recheck authorization inside the mutation transaction.

Revocation contract — applies to requests that start after the revoking transaction commits:

| Event | Response |
|---|---|
| Role removed / required scope removed | 403 |
| Current session revoked | 401 |
| Logout all | 401 |
| User disabled / deleted | 401 |
| Password reset | 401 |

Version changes:

| Event | token_version | authorization_version | Also |
|---|---|---|---|
| Profile change | – | – | row_version |
| Password change / reset | ++ | ++ | revoke all sessions |
| User disabled / deleted | ++ | ++ | revoke all sessions |
| Role assigned / removed | – | ++ | row_version |
| Role scopes changed | – | ++ for every holder (same tx, ordered locks) | role row_version |
| Logout all | ++ | – | revoke all sessions |
| Logout one device | – | – | revoke that session |

Refresh rotation (one transaction): lock the token row `FOR UPDATE`, check ownership, expiry, revocation, session, user status and `tv`, detect reuse, revoke old, insert new, set `replaced_by`, update session `last_used_at`, commit, then respond. Reuse of a rotated token revokes the whole family and its session and writes a security audit event in one transaction.

Lost-response policy (v1): clients serialize refresh calls and never auto-retry an ambiguous refresh; strict reuse detection applies otherwise.

Client storage:
- Web: refresh token in an HttpOnly, Secure, SameSite=Lax cookie scoped to `/v1/auth`; signed double-submit CSRF token and Origin check on cookie-authenticated state changes; never localStorage.
- Mobile: Keychain / Android Keystore; bearer tokens; browser CORS/CSRF rules not applied.
- Tokens are never logged.

## 6. RBAC

`EffectiveScopes(user) = ⋃ scopes(r) for r in roles(user)`. Deny by default.

Authorize(principal, action, resource):
1. Account and session valid.
2. Resolve current effective scopes.
3. Required action scope present.
4. Resource ownership or administrative access.
5. Additional conditions (e.g. MFA).
6. Allow, otherwise deny.

`:self` scopes never grant access to other users' resources.

Delegation:
- A grantor can assign only roles listed in `role_grantable_roles` for one of their roles (super_admin → all; admin → approved operational roles; user → none).
- No self-grant of privileged roles; no editing a held role to escalate.
- Only super_admin grants or revokes super_admin.
- System roles cannot be deleted; their scopes are protected.
- Privileged assignments require MFA; a role cannot gain admin scopes while any holder lacks MFA.
- The last active super_admin cannot be removed; privileged mutations serialize on `SELECT … FROM authz_control FOR UPDATE`.
- Assignment, version bumps and audit happen in one transaction.

Initial scopes: `users:read`, `users:read:self`, `users:write`, `users:write:self`, `users:delete`, `users:delete:self`, `roles:read`, `roles:create`, `roles:update`, `roles:delete`, `roles:assign`, `roles:manage_permissions`, `auth:manage`, `audit:read`.

Implementation (Stage 12):
- **Scopes:** typed constants in `internal/rbac/registry.go`. A test keeps them identical to the seeded `scopes` table.
- **Policies:** every API operation has a policy in `internal/rbac/policy.go`: public, authenticated, or the scopes it needs plus an optional MFA flag. Each operation in `api/openapi.yaml` declares the same rules in `x-required-scopes` and `x-mfa-required`, and a test checks the two match exactly.
- **Routes:** routes are mounted only through `Guard.Mount(operationId)`, which takes the method and path from the policy. A test checks every served route has a policy.
- **Check order:** scopes (403 `RBAC_INSUFFICIENT_SCOPE`), then MFA (403 `AUTH_MFA_REQUIRED`). Ownership is checked in services with `rbac.CanAccess` (403 `RBAC_RESOURCE_FORBIDDEN`); a `:self` scope never reaches another user's data.
- **MFA requirement:** for now it means the caller has an active TOTP factor. Stage 17 must revoke the caller's other sessions when MFA is activated, so every live session of an enrolled user was MFA-verified.
- **Recheck inside mutations:** sensitive writes call `rbac.RecheckTx`. It share-locks the caller's user row and re-reads scopes from PostgreSQL, so no permission change can commit between the check and the write.
  - Privileged mutations: take `authz_control` first, then recheck, then lock other users by id.
  - Other mutations should opt into deadlock retry.
- **Management boundary (Stage 14):** an admin may change or delete another user only if every role that user holds is one the admin could grant (`role_grantable_roles`). So an admin manages ordinary users but not peer admins or super admins. Nobody can act on their own account through `/v1/admin` (self-service has its own re-authenticated endpoints).
  - The check runs inside the mutation transaction, after `authz_control` is locked and after `RecheckTx`.
  - Admin user updates and deletes always take `authz_control`, so they serialize with role changes.
- **If-Match:** only strong ETags of the form `"vN"` count, and a list matches if any tag is current. Missing, `*` or malformed returns 428; weak or stale returns 412. The version is compared again under the row lock.
- **Role management (Stage 15)**, in `internal/rbac/roles.go`. Every mutation runs in one transaction with the same lock order: `authz_control`, then `RecheckTx` on the actor, then the role row, then affected users by id. Each change bumps `authorization_version` for every affected user in that transaction.
  - **Role design:** the actor may only add scopes it holds itself, and may not add scopes to a role it holds. Adding a privileged scope is refused while any holder lacks MFA. System roles cannot be renamed, deleted, or have their scopes changed; they can be re-described.
  - **New roles:** a new role is granted only by super_admin (a delegation row is added at creation).
  - **Deleting roles:** a role still assigned to anyone, including soft-deleted accounts, cannot be deleted (`ROLE_IN_USE`).
  - **Assignment checks, in this order:**
    1. Management boundary for other users, or no privileged changes to oneself.
    2. Every added or removed role must be delegable; `super_admin` only by a super_admin.
    3. Privileged roles go only to accounts with MFA.
    4. The last active super admin keeps the role. Given rule 1 this is defense in depth: an active super admin acting on another always remains.
  - Only added and removed rows change, so `granted_by` and `granted_at` of kept roles are preserved.
  - **Invariant that holders of privileged roles have MFA:** Stage 17 must refuse disabling MFA while the user holds a privileged role.
- **Audit (Stage 16)**, in `internal/audit`. `audit.Record` refuses to run outside a `database.WithTx` context, so a change and its audit row always commit or roll back together. Refused or failed requests leave no row.
  - **Each row carries:** the actor (the authenticated caller, or explicit for sign-in and token reuse; none for signup), and the request id, client IP and user agent taken from the request context.
  - **Allowlisted fields only:**
    - `before_state` / `after_state`, per target type:
      - user: `email`, `full_name`, `status`, `email_verified`, `roles`
      - role: `name`, `description`, `is_system`, `scopes`
      - session: `client_type`, `device_name`
    - `metadata`: `reason`, `family_id`, `sessions_revoked`, `self_service`
    - Any other field, nested object or unsupported type fails the event, and with it the change. So a programming mistake cannot leak a secret into the log.
  - **Recorded actions:** `user.created`, `user.updated`, `user.deleted`, `user.password.changed`, `user.sessions.revoked`, `user.roles.replaced`, `session.created`, `session.revoked`, `auth.refresh_reuse_detected`, `role.created`, `role.updated`, `role.deleted`, `role.scopes.replaced`.
  - **Not recorded:**
    - Routine refresh-token rotation, which would be high volume; reuse is recorded.
    - Failed sign-ins, which are not changes; Stage 19 adds them as metrics and logs.
  - **Append-only:** the app role can only `SELECT`/`INSERT`, and a trigger rejects `UPDATE`. Retention deletes run as the migration role.
- **E-mail flows and MFA (Stage 17).**
  - **One-time tokens** (verification 24 h, reset 30 min): 256-bit random, base64url; only the SHA-256 is stored.
    - Issuing a token deletes older unused ones.
    - Resend and forgot-password do nothing for unknown, verified or disabled addresses, or within 60 s of the last token. Both always answer 202.
    - A second signup for a registered address sends an "account exists" e-mail instead.
    - Unknown, used and expired tokens give the same `AUTH_ONE_TIME_TOKEN_INVALID`.
  - **Password reset:**
    - The new password is validated (policy plus breach screening) before the token is consumed, so a rejected password doesn't waste the link.
    - Success bumps token and authorization versions and revokes every session and refresh token.
    - It also marks the e-mail verified, because the link proves control of the address.
  - **TOTP** (RFC 6238; HMAC-SHA1, 30 s, 6 digits, ±1 step):
    - The secret is AES-256-GCM sealed with the active key version, bound to (user, factor) as associated data. Keys are files `v<N>.key` in `ENCRYPTION_KEYS_DIR`, created with `admin enc-keygen`; old versions stay to open old data.
    - Each accepted time-step is recorded and must increase, so a code works once.
    - Activation issues 10 recovery codes (60 bits each, SHA-256 stored, single use, case and dashes forgiven) and signs out every other session.
    - Disabling needs the password and a code, and is refused (`RBAC_MFA_REQUIRED_FOR_ROLE`) while the user holds a privileged role; the check runs under `authz_control`.
    - Code attempts at activation, rotation, disable and sign-in draw from the per-account sign-in budget.
  - **Sign-in with MFA:** the challenge token is checked against the account's current `token_version`. The client type is sent with `POST /v1/auth/mfa/verify`.
  - **Mail:** e-mails go through `mail.Mailer` inside the change's transaction. Since Stage 18 they go to the transactional outbox (below); the token is never logged.
- **Outbox and idempotency (Stage 18).**
  - **Enqueue:** `outbox.Mailer` is the production `mail.Mailer`. It writes `outbox_emails` in the change's transaction and refuses to run outside one.
    - The payload (kind, recipient, token) is AES-256-GCM sealed and bound to the row id.
    - `dedup_key` is the kind plus a SHA-256 of the recipient and token, so retries store one row. "Account exists" notices are limited to one per address per hour.
  - **Delivery:** `outbox.Worker` claims due rows with `FOR UPDATE SKIP LOCKED` under a lease (`OUTBOX_LEASE`). It sends each row with `MAIL_SEND_TIMEOUT`, then records the outcome in one transaction with an audit row (`email.delivered` / `email.dead_lettered`).
    - The record is guarded by `attempts`, so a worker whose lease expired cannot overwrite the re-claiming worker's result.
    - **Failures:** a temporary failure reschedules with exponential backoff (`OUTBOX_BACKOFF_BASE`·2^(n-1), capped, ±10% jitter). A permanent one (5xx, invalid address) or reaching `OUTBOX_MAX_ATTEMPTS` dead-letters the row.
    - **Crash recovery:** rows a crashed worker held are re-claimed once the lease expires.
  - **Senders:**
    - SMTP (STARTTLS or implicit TLS required when deployed; header injection refused).
    - `file` for development, writing `.eml` files with live tokens. Config forbids it when deployed.
    - `none` leaves rows waiting.
  - **Where the worker runs:** in `cmd/worker` (which also runs the hourly clean-up of expired tokens, sessions, idempotency records and sent e-mails older than 7 days), and inside the API when `OUTBOX_WORKER_IN_API=true`.
  - **Idempotency-Key** on signup, forgot-password and resend-verification:
    - First use stores the response for 24 h; a 5xx releases the key.
    - Same key and same request (method, path, body hash) replays the stored response with `Idempotent-Replayed: true`, and nothing runs.
    - A different request with the key gets `409 IDEMPOTENCY_KEY_REUSED`; a retry while the first is still running gets `409 IDEMPOTENCY_REQUEST_IN_PROGRESS` with `Retry-After`.
    - Keys are scoped per operation. Replayed JSON is semantically identical, since `jsonb` normalizes whitespace.

## 7. Passwords and MFA

- Argon2id with benchmarked parameters, PHC-encoded, per-password salt, constant-time compare, dummy verification for unknown accounts, concurrency-limited hashing, length 8–128 without truncation, rehash on login when parameters change, generic sign-in errors.
  - Defaults: 64 MiB, t=3, p=2, 16-byte salt, 32-byte tag, at most 4 concurrent hashes (≈256 MiB peak). Measured 65–77 ms per hash on a 14-core development machine (2026-12-09). Re-measure on production hardware with `go run ./cmd/admin argon2-bench` and set `PASSWORD_HASH_*`; existing hashes are upgraded at the next sign-in.
  - Passwords are NFKC-normalized before hashing (NIST SP 800-63B), so equivalent Unicode spellings match on every device.
  - Breached-password screening is a `BreachChecker` hook; the implementation (local list or the HIBP range API, which only receives a 5-character SHA-1 prefix) is decided in Stage 10.
- Throttling per IP and per account with backoff; no permanent lockout.
- TOTP lifecycle: begin → encrypted pending secret (AES-GCM, versioned keys stored outside PostgreSQL) → verify first code → activate → hashed recovery codes → rotate codes → disable only after recent re-authentication. Reused time-steps rejected; verification rate-limited. MFA required for privileged accounts.
- Password-reset tokens are hashed, single-use and expire; a reset invalidates all sessions.

## 8. API conventions

- JSON; errors as RFC 9457 `application/problem+json` with stable codes (`AUTH_INVALID_CREDENTIALS`, `AUTH_TOKEN_EXPIRED`, `AUTH_SESSION_REVOKED`, `AUTH_MFA_REQUIRED`, `RBAC_INSUFFICIENT_SCOPE`, `RBAC_RESOURCE_FORBIDDEN`, `RBAC_ROLE_NOT_DELEGABLE`, `USER_NOT_FOUND`, `USER_EMAIL_ALREADY_EXISTS`, `USER_VERSION_CONFLICT`, …). Never expose SQL or constraint names.
- Request body size limit; validated DTOs; separate self and admin update DTOs (never bind to DB models).
- Keyset pagination: default 20, max 100, ordered `created_at DESC, id DESC`, opaque cursor, whitelisted sort and filter fields.
- Optimistic concurrency (`ETag`/`If-Match` from `row_version`) on admin user PATCH, role PATCH, role-scope PUT, user-role PUT: 412 on mismatch, 428 when missing.
- `Idempotency-Key` on signup, forgot-password, resend-verification, backed by `idempotency_records`; same key with a different body → 409.
- Endpoint list: `api/openapi.yaml` (contract-first, written before handlers).

## 9. HTTP, resilience, observability

Middleware order: request ID → trusted-proxy client IP → recovery → logging (redacted) → tracing → security headers → CORS allowlist → body limit → rate limit → authentication → authorization → handler. `X-Forwarded-For` only from configured proxies.

Server: explicit ReadHeader/Read/Write/Idle timeouts, max header bytes, graceful shutdown with context propagation to handlers and DB calls.

| Failure | Behaviour |
|---|---|
| PostgreSQL down | authentication fails; `/readyz` fails |
| Redis cache down | scopes resolved from PostgreSQL; still ready |
| Redis rate limiter down | bounded local emergency limiter; auth endpoints fail closed when exhausted |

Endpoints: `/healthz` (process alive), `/readyz` (PostgreSQL gating, Redis reported), `/metrics`. Metrics use bounded labels (route template, status class) — never user IDs or emails. Traces cover HTTP and DB without SQL parameters.

Implementation details (Stage 19):

- **Metrics** (`internal/platform/metrics`, its own Prometheus registry):
  - Served at `/metrics` on `HTTP_METRICS_PORT` (default 9090) by both `cmd/api` and `cmd/worker`, never on the public port.
  - Labels are bounded by construction: route templates (unmatched requests share `route="unmatched"`), status classes, sqlc query names and small fixed result sets. A test checks no raw path, e-mail, id or token appears.
  - **Series:**
    - **HTTP:** `http_requests_total{method,route,status_class}`, `http_request_duration_seconds{method,route}`, `http_requests_in_flight`.
    - **Authentication:** `auth_signin_total{result}`, `auth_mfa_verifications_total{result}`, and `auth_refresh_total{result}` (`reused` is the token-theft signal).
    - **Authorization and limits:** `authz_denied_total{reason}`, `ratelimit_decisions_total{policy,decision}` (`degraded` = local fallback), `scope_cache_total{result}`.
    - **Database:** `db_query_duration_seconds{query}`, `db_query_errors_total{query}`, and the `db_pool_*` connection-pool gauges and counters.
    - **Outbox:** `outbox_emails_total{result}`, `outbox_emails{status}`.
    - **Runtime:** Go runtime and process metrics.
- **Traces:** one server span per request named `METHOD /route/template`, continuing an incoming W3C `traceparent`, with route, status and request id attributes. Every query is a child span named `db <sqlc query name>` with no SQL text or parameters, and failures carry only the SQLSTATE. Export uses OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, parent-based with `OTEL_SAMPLE_RATIO` for new traces.
- **Logs:** refused sign-ins are logged (result and client IP, no e-mail). The access log carries `trace_id`.
- **Outages:**
  - PostgreSQL unreachable: `/readyz` 503, and requests that need the database answer `503 SERVICE_UNAVAILABLE` with `Retry-After` (`database.IsUnavailable`), never 500.
  - Redis unreachable: the API keeps serving with the scope cache and rate limiter on fallbacks, and `/readyz` reports `degraded`.

Implementation details (Stage 11):

- **Client IP**: when the TCP peer is a trusted proxy, `X-Forwarded-For` is walked right to left and the first untrusted address is the client. Addresses a client prepends are never used, and a malformed hop stops the walk at the last trusted hop.
- **Access log**: one line per request, with method, path (no query string), route, status, bytes, duration, client IP, user ID and trace ID. No headers or bodies are logged. A panic is logged as a 500.
- **Rate limiting** uses GCRA, in Redis via a Lua script on the server clock, so all instances share one budget.
  - Keys are the client IP, or the `/64` for IPv6.
  - `global` applies to every request except `/healthz` and `/readyz`.
  - `auth` applies to signup, signin and refresh, per IP, and fails closed.
  - `signin_account` is keyed on the SHA-256 of the case-folded normalized e-mail. It applies whether or not the account exists.
  - While Redis is failing it is skipped for 2 s at a time, and each instance uses a bounded in-memory limiter (`RATE_LIMIT_LOCAL_MAX_KEYS`).
  - In that degraded mode, auth endpoints also draw from a per-instance budget (`RATE_LIMIT_AUTH_EMERGENCY_PER_MINUTE`). They answer `503` + `Retry-After` when that budget runs out or the local table is full.
  - `429 RATE_LIMITED` carries `Retry-After` and the `RateLimit-*` headers.
- **Authorization**: `RequireScopes` runs after `Authenticate`. Scopes are cached in Redis at `authorization:{user_id}:{av}`, where `av` is the version authentication just read from PostgreSQL. On a cache miss, version and scopes are read in one REPEATABLE READ snapshot and cached under the version that snapshot saw. A corrupt entry or a Redis error falls back to PostgreSQL. A database error returns `503`, never an allow.

## 10. Email outbox

`outbox_emails` rows are written in the same transaction as the token they deliver, with an encrypted payload and a unique dedup key. Workers claim with `FOR UPDATE SKIP LOCKED`, hold a lease via `locked_at`, retry with exponential backoff up to a maximum, then mark dead-letter. Provider calls have timeouts; deliveries are audited.

## 11. Operations

- First super_admin: `cmd/admin bootstrap-admin` — only when none exists, password via secure prompt, no defaults, transactional, audited, refuses afterwards.
- Configuration: typed env struct validated at startup; missing production secrets fail startup; secrets from a secret manager; `.env` never committed; secrets never exposed in logs or health endpoints.
- CI: pinned Go, fmt, vet, golangci-lint, unit, race, integration (PostgreSQL + Redis containers), security suites, migration up/down, govulncheck, dependency and image scanning, SBOM, signed immutable images, actions pinned by SHA, no production secrets for fork PRs, protected main with required review.
- Backups: automated, point-in-time recovery, encrypted, retention policy, documented RPO/RTO, regular restore drills.
