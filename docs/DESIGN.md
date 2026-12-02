# Design document: Multi-Tenant User Management System

**Stack:** Go 1.26 · Gin · PostgreSQL 17 (pgx, sqlc, golang-migrate) · Redis 7 · Docker Compose

## 1. Architecture

```
API clients (Postman, a web app, other services)
   │  HTTPS + JSON
Gin middleware: request-id → recovery → log → metrics → security headers → CORS → body limit
   → authenticate (JWT) → rate limit → authz.Require(permission)
Module (auth, tenant, user, role, audit):  handler.go → service.go → repository.go
   │ pgxpool (sqlc, type-safe SQL)                  │ Redis (pipelined)
PostgreSQL: source of truth                      permission/session cache, rate limits
```

* **Clean architecture per module.** Handlers bind and validate. Services hold the rules and
  return typed `apperr` errors, mapped to HTTP codes in one place. Repositories are small
  interfaces implemented by sqlc code, which in-memory fakes replace in unit tests.
* **Transactions.** `database.Tx[R]` hands a service a transaction-bound repository. Every change
  and its **audit row commit atomically**. Errors share one envelope:
  `{"error":{"code","message","details","request_id"}}`.

## 2. Tenant isolation strategy

The data model is a shared schema with a `tenant_id` column, as the assignment specifies. Four layers enforce isolation:

1. **Tenant from the token only.** It comes from the JWT `tid` claim, never from the URL or body.
2. **Every tenant query filters by `tenant_id`.** Another tenant's row is simply "not found",
   returning **404**, indistinguishable from a non-existent id.
3. **The database refuses cross-tenant links.** Composite FKs `(tenant_id, role_id) → roles(tenant_id, id)`
   and `(tenant_id, user_id) → tenant_memberships` block mixing tenants even if code has a bug.
4. **Tests prove it.** 10 endpoints are called with another tenant's ids and must return 404.
   Audit-log scoping, member removal and tenant suspension are also tested.

Users are **global identities**, linked to tenants through `tenant_memberships`, so one person can
join many tenants: creating a user whose e-mail already has an account adds a membership instead of a
second account. Soft delete happens per tenant (the membership) or globally (by a platform admin).

## 3. RBAC and token design

* **Permissions:** a fixed `resource:action` catalogue (13 codes, seeded). **Roles are
  tenant-defined.** Each tenant has a protected *Owner* role that always holds every permission
  and must keep at least one active holder. A user's permissions are the union of their roles.
* **Escalation guard.** Nobody can add or remove a permission they don't hold, whether through a
  role or a role assignment.
* **Access token:** a 15-minute HS256 JWT with `sub`, `tid`, `sid`, `scope` and a `kid` header
  for key rotation. Permissions are **not** in the token; they are resolved per request, so
  revocation is immediate.
* **Refresh token:** 256-bit opaque, stored as SHA-256, valid 7 days, **rotated on each use**.
  Reusing a spent token is treated as theft and revokes the session.
* **Sessions** live in Postgres and are cached in Redis. Logout, password change, member removal
  and suspension therefore cut access instantly.
* **401 vs 403.** Authentication returns 401 for an invalid or expired token, a revoked session, a
  suspended tenant or a removed membership. `authz.Require` returns 403 with `missing_permissions`.
* **Hardening:** bcrypt (cost 12) with a timing-safe login that prevents user enumeration; a
  password policy (length, upper/lowercase, digit); Redis rate limits on login and per caller; and
  an append-only audit log enforced by a database trigger.

## 4. Scaling approach

* **Stateless API.** Replicas scale horizontally. Sessions, rate limits and caches are in Redis.
* **Cached authorization** with a per-tenant version key. Any role, assignment, membership or
  status change runs `INCR authz:ver:{tenant}`, an O(1) invalidation of the whole tenant. The hot
  path is **2 pipelined Redis round trips and no SQL**. If Redis is down, Postgres answers instead:
  slower, never wrong.
* **Indexed, bounded queries:**
    - every index starts with `tenant_id`
    - `pg_trgm` serves search
    - roles are batch-loaded (no N+1)
    - page size is capped at 100
    - the audit log uses **keyset pagination**
    - pool limits, `statement_timeout`, HTTP timeouts and graceful shutdown are all set
* **Observable:** Prometheus metrics at `/metrics` (per-route rate, errors and latency, DB-pool
  saturation, cache hit ratio) and JSON logs whose request id also appears in error bodies and audit rows.

## 5. Key trade-offs

| Decision | Benefit | Cost / mitigation |
|---|---|---|
| Shared schema + `tenant_id` | One migration path, cheap tenants | Relies on query discipline; mitigated by composite FKs and tests (RLS planned) |
| Permissions resolved per request, not in the JWT | Instant revocation, small tokens | 2 Redis round trips per request |
| HS256 JWT with `kid` rotation | Simple, single issuer | Other services need the secret; use EdDSA + JWKS if they must verify |
| Global accounts, per-tenant membership | One identity and password across tenants | E-mail/password editable only by the user or a platform admin; adding an existing account needs no consent from that person (invitations fix this) |
| Audit row written in the business transaction | Audit never lost or invented | Extra insert per write; at very high volume, stream via an outbox |

## 6. Next steps

1. **Implemented on the `additional-feature` branch:** e-mail invitations (consent before joining),
   TOTP 2FA, account lockout, per-tenant password policy, password reset, session management,
   API keys, CSV import/export, idempotency keys, ETag optimistic locking, dashboard stats,
   a Next.js admin console, Grafana dashboard and a k6 load test.
2. Postgres **Row-Level Security** (`SET LOCAL app.tenant_id`) as a fourth isolation wall.
3. **Transactional outbox** and **monthly partitions** for `audit_logs`; read replicas, PgBouncer, Redis HA.
4. **EdDSA + JWKS**, SSO (OIDC/SAML); **OpenTelemetry** tracing; Helm chart.
