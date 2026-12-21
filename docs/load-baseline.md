# Load test baseline

## 2026-12-22 — development machine

| | |
|---|---|
| Build | Stage 20 (`go build ./cmd/api`), production Argon2id settings (64 MiB, t=3, p=2) |
| Machine | Windows 11, 14 cores; PostgreSQL 18.7 and Redis 7.0 in WSL2 on the same machine |
| Config | defaults (20 DB connections), `LOG_LEVEL=warn`, global rate limit raised for the run |
| Tool | `go run ./tests/load/baseline -c 50 -d 45s` (k6 not installed locally; `tests/load/auth.js` is the CI equivalent) |

**`GET /v1/users/me`** (JWT verification, session/version check, scope
resolution, profile read: about four queries per request)

| Clients | Requests | Throughput | p50 | p95 | p99 | max | Errors |
|---|---|---|---|---|---|---|---|
| 50 | 76,488 in 45 s | 1,700 req/s | 27.3 ms | 47.8 ms | 65.3 ms | 337.8 ms | 0 |

**`POST /v1/auth/signin`** (Argon2id): p50 125 ms, max 138 ms (5 sequential
sign-ins; deliberately slow, and limited by the per-IP and per-account
throttles in production).

Observations:

- The connection pool is the bottleneck at 50 clients: `db_pool_acquire_wait_total`
  was 158,532 (most acquisitions waited) with 20 connections. Raising
  `DATABASE_MAX_CONNECTIONS` (within the server's `max_connections`
  across all instances) or adding instances raises throughput; measure on
  production-like hardware before choosing.
- Memory: about 61 MB resident; 14 goroutines when idle after the run.
- Rate limits: one load generator is one IP. The run raised
  `RATE_LIMIT_GLOBAL_PER_MINUTE`; sign-in load is bounded by design.

Re-run on staging with `.github/workflows/load-test.yml` and add the
results below; compare with this table before every release that touches
the request path.
