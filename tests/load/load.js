// k6 load test: realistic mix of authenticated, tenant-scoped traffic.
//
//   make loadtest                       (against a running stack)
//   BASE_URL=http://host:8080 k6 run tests/load/load.js
//
// Every request goes through the full pipeline: JWT verification, session
// revocation check, tenant/membership check and permission resolution
// (Redis-cached), then a tenant-scoped, indexed PostgreSQL query.
//
// NOTE: the default per-user API rate limit (1200 req/min) would throttle a
// benchmark that reuses a few accounts; start the API with
// API_RATE_LIMIT_PER_MIN=10000000 for capacity testing.
import http from 'k6/http';
import { check, group } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const BASE = (__ENV.BASE_URL || 'http://localhost:8080') + '/api/v1';
const PASSWORD = __ENV.DEMO_PASSWORD || 'Passw0rd!';
const VUS = parseInt(__ENV.VUS || '100', 10);

export const options = {
  scenarios: {
    steady: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '15s', target: Math.ceil(VUS / 2) },
        { duration: '60s', target: VUS },
        { duration: '15s', target: 0 },
      ],
      gracefulRampDown: '5s',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{kind:read}': ['p(95)<150', 'p(99)<300'],
    'http_req_duration{kind:write}': ['p(95)<300'],
    forbidden_as_expected: ['rate>0.99'],
  },
  summaryTrendStats: ['avg', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

const forbiddenOK = new Rate('forbidden_as_expected');
const authzLatency = new Trend('authz_check_latency', true);

function login(email, tenant) {
  const r = http.post(`${BASE}/auth/login`, JSON.stringify({ email, password: PASSWORD, tenant_code: tenant }),
    { headers: { 'Content-Type': 'application/json' } });
  if (r.status !== 200) throw new Error(`login ${email} failed: ${r.status} ${r.body}`);
  return r.json('data.access_token');
}

export function setup() {
  const owner = login('owner@neosofttech.test', 'neosofttech');
  const manager = login('manager@neosofttech.test', 'neosofttech');
  const airtel = login('owner@airtel.test', 'airtel');
  // Throwaway users for reads and writes, so the demo accounts are never modified.
  const run = Date.now().toString(36);
  const ids = [];
  for (let i = 0; i < 20; i++) {
    const r = http.post(`${BASE}/users`, JSON.stringify({ email: `load-${run}-${i}@neosofttech.test`, full_name: `Load user ${i}`, password: 'L0ad-Test-Pass' }),
      { headers: { Authorization: `Bearer ${owner}`, 'Content-Type': 'application/json' } });
    if (r.status !== 201) throw new Error(`create load user failed: ${r.status} ${r.body}`);
    ids.push(r.json('data.id'));
  }
  return { owner, manager, airtel, userIds: ids };
}

export default function (data) {
  const as = (tok, kind) => ({ headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' }, tags: { kind } });
  const id = data.userIds[Math.floor(Math.random() * data.userIds.length)];
  const roll = Math.random();

  if (roll < 0.35) {
    group('list users (search + paginate)', () => {
      const r = http.get(`${BASE}/users?limit=20&search=a&sort=email`, as(data.manager, 'read'));
      check(r, { 'list 200': (x) => x.status === 200 });
    });
  } else if (roll < 0.55) {
    group('get user', () => {
      const r = http.get(`${BASE}/users/${id}`, as(data.owner, 'read'));
      check(r, { 'get 200': (x) => x.status === 200 });
    });
  } else if (roll < 0.65) {
    group('role matrix', () => {
      const r = http.get(`${BASE}/roles/matrix`, as(data.owner, 'read'));
      check(r, { 'matrix 200': (x) => x.status === 200 });
    });
  } else if (roll < 0.75) {
    group('authz check', () => {
      const r = http.post(`${BASE}/authz/check`, JSON.stringify({ permissions: ['user:create', 'user:delete'] }), as(data.manager, 'read'));
      authzLatency.add(r.timings.duration);
      check(r, { 'check 200': (x) => x.status === 200 });
    });
  } else if (roll < 0.85) {
    group('me', () => {
      const r = http.get(`${BASE}/me`, as(data.manager, 'read'));
      check(r, { 'me 200': (x) => x.status === 200 });
    });
  } else if (roll < 0.92) {
    group('forbidden + cross-tenant (must be denied)', () => {
      const denied = (tok, status) => Object.assign(as(tok, 'read'), { responseCallback: http.expectedStatuses(status) });
      const f = http.del(`${BASE}/users/${id}`, null, denied(data.manager, 403)); // manager lacks user:delete
      const x = http.get(`${BASE}/users/${id}`, denied(data.airtel, 404));         // other tenant -> 404
      forbiddenOK.add(f.status === 403);
      forbiddenOK.add(x.status === 404);
    });
  } else {
    group('update user (write + audit log in one tx)', () => {
      const r = http.patch(`${BASE}/users/${id}`, JSON.stringify({ full_name: `Load user ${__VU}-${__ITER}` }), as(data.owner, 'write'));
      check(r, { 'patch 200': (x) => x.status === 200 });
    });
  }
}

export function handleSummary(data) {
  return {
    stdout: textSummary(data),
    [`/scripts/results/summary-${VUS}vus.json`]: JSON.stringify(data, null, 2),
  };
}

function textSummary(data) {
  const m = data.metrics;
  const fmt = (v) => (v === undefined ? 'n/a' : `${v.toFixed(2)} ms`);
  const d = m.http_req_duration.values;
  return [
    '',
    '=== User Management API load test ===',
    `requests:        ${m.http_reqs.values.count} (${m.http_reqs.values.rate.toFixed(1)} req/s)`,
    `failed:          ${(m.http_req_failed.values.rate * 100).toFixed(2)} %`,
    `latency avg:     ${fmt(d.avg)}`,
    `latency p50:     ${fmt(d.med)}`,
    `latency p95:     ${fmt(d['p(95)'])}`,
    `latency p99:     ${fmt(d['p(99)'])}`,
    `denied correctly:${(m.forbidden_as_expected.values.rate * 100).toFixed(2)} %`,
    '',
  ].join('\n');
}
