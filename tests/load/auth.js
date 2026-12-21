// k6 load test: the authenticated hot path and sign-in.
//
//   BASE_URL=https://api.staging.example.com LOAD_TEST_PASSWORD=... k6 run tests/load/auth.js
//
// One load generator is one client IP, so the target must allow the load:
// raise RATE_LIMIT_GLOBAL_PER_MINUTE there (sign-in stays within the
// per-IP auth limit by design: it is the expensive, Argon2id path).
import http from 'k6/http';
import { check, fail } from 'k6';

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const PASSWORD = __ENV.LOAD_TEST_PASSWORD || 'Load-test-password-2026';
const USERS = 5;
const RUN = `${Date.now()}`;

export const options = {
  scenarios: {
    // Authenticated reads: token check, session check, scope check, profile.
    me: {
      executor: 'ramping-vus',
      exec: 'me',
      startVUs: 0,
      stages: [
        { duration: '30s', target: Number(__ENV.VUS || 50) },
        { duration: '1m', target: Number(__ENV.VUS || 50) },
        { duration: '15s', target: 0 },
      ],
    },
    // Sign-in at 8/min: with setup's 10 auth requests it stays inside the
    // per-IP auth limit (20/min) and the per-account limit (10/min).
    signin: {
      executor: 'constant-arrival-rate',
      exec: 'signin',
      rate: 8, timeUnit: '1m', duration: '1m45s',
      preAllocatedVUs: 2,
    },
  },
  thresholds: {
    'http_req_failed{scenario:me}': ['rate<0.01'],
    'http_req_duration{scenario:me}': ['p(95)<150', 'p(99)<400'],
    'http_req_duration{scenario:signin}': ['p(95)<800'],
    checks: ['rate>0.99'],
  },
};

const json = { headers: { 'Content-Type': 'application/json' } };
const email = (i) => `load-${RUN}-${i}@load-test.example`;

export function setup() {
  const tokens = [];
  for (let i = 0; i < USERS; i++) {
    http.post(`${BASE}/v1/auth/signup`, JSON.stringify({ email: email(i), password: PASSWORD, full_name: `Load ${i}` }), json);
    const r = http.post(`${BASE}/v1/auth/signin`, JSON.stringify({ email: email(i), password: PASSWORD, client_type: 'mobile' }), json);
    if (r.status !== 200) fail(`setup sign-in ${i}: ${r.status} ${r.body}`);
    tokens.push(r.json('access_token'));
  }
  return { tokens };
}

export function me(data) {
  const token = data.tokens[__VU % data.tokens.length];
  const r = http.get(`${BASE}/v1/users/me`, { headers: { Authorization: `Bearer ${token}` }, tags: { name: 'GET /v1/users/me' } });
  check(r, { 'me 200': (x) => x.status === 200 });
}

export function signin() {
  const i = Math.floor(Math.random() * USERS);
  const r = http.post(`${BASE}/v1/auth/signin`, JSON.stringify({ email: email(i), password: PASSWORD, client_type: 'mobile' }),
    Object.assign({ tags: { name: 'POST /v1/auth/signin' } }, json));
  check(r, { 'signin 200': (x) => x.status === 200 });
}
