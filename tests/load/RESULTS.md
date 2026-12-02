# Load test results

Script: [`load.js`](load.js) (k6). The traffic mix is designed to exercise the paths that matter
for a multi-tenant user-management service.

| Share | Request | What it exercises |
|------:|---------|-------------------|
| 35 % | `GET /users?search=a&sort=email&limit=20` | tenant-scoped search + count + batched role lookup |
| 20 % | `GET /users/{id}` | single-row tenant-scoped read |
| 10 % | `GET /roles/matrix` | role × permission matrix (3 queries) |
| 10 % | `POST /authz/check` | pure authorization path (no SQL when cached) |
| 10 % | `GET /me` | profile, roles, memberships |
| 7 % | `DELETE /users/{id}` as Manager → **403**; `GET` from another tenant → **404** | RBAC denial + tenant isolation under load |
| 8 % | `PATCH /users/{id}` | write + audit-log insert in one transaction |

Every request is fully authenticated. The JWT is verified, then session revocation, tenant and
membership state, and the permission set are checked. Those checks use Redis in 2 pipelined
round trips. Finally the tenant-scoped, indexed SQL query runs.

## Environment

All of the following ran on **one 2-vCPU / 8 GB VM**: the API (1 instance), PostgreSQL 17,
Redis 7, Prometheus, Grafana and the k6 load generator itself. The numbers are therefore a
*floor*: every component competes for the same 2 cores.

Settings: `DB_MAX_CONNS=25`. `API_RATE_LIMIT_PER_MIN` was raised for the benchmark, because the
test reuses a few accounts and would otherwise be throttled by design.

## Results (90 s ramp, 0 → N virtual users, no think time)

| Virtual users | Requests | Throughput | Errors | p50 | p95 (reads) | p95 (writes) | p99 | Denials correct |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 30  | 80,230 | **889 req/s** | 0.00 % | 14.8 ms | 50.2 ms | 113.4 ms | 99.2 ms | 100 % |
| 100 | 87,508 | **970 req/s** | 0.00 % | 55.9 ms | 143.3 ms | 237.1 ms | 211.8 ms | 100 % |

Authorization-only path (`POST /authz/check`): p95 **20.9 ms** at 30 VUs and **57.6 ms** at
100 VUs. Raw k6 output is in [`results/`](results).

## What the metrics showed (Grafana / Prometheus)

* **Permission cache hit ratio: 100 %** during the steady state. Authorization added no SQL load.
* Throughput plateaus at about 950 req/s between 30 and 100 VUs, while latency grows. That is a
  CPU-saturated box: even the SQL-free `authz/check` endpoint slowed down at 100 VUs.
* `db_pool_acquire_wait_total` grew at 100 VUs, meaning requests queued for one of the 25
  connections. On a dedicated DB host the pool could be raised. On a shared 2-core box,
  raising it would only add contention.
* One optimisation came out of this test: the per-request authorization originally made
  6 sequential Redis calls. It now makes 2 pipelined round trips (`authz.Resolver.AuthorizeSession`).

## How it scales beyond one box

The API is stateless: tokens are verified locally, and sessions, rate limits, idempotency keys
and the permission cache all live in Redis. Throughput therefore scales roughly linearly with
API replicas behind a load balancer, until PostgreSQL becomes the limit. The next steps are
listed in the design document: read replicas for list endpoints, PgBouncer, and partitioning
`audit_logs` by month.

## Reproduce

```bash
API_RATE_LIMIT_PER_MIN=100000000 docker compose up -d
docker run --rm --network host -e VUS=100 -v $PWD/tests/load:/scripts grafana/k6 run /scripts/load.js
# watch it live: http://localhost:3001 (Grafana → "User Management API")
```
