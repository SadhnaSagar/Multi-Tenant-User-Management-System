# Design document: Multi-Tenant User Management System

**Stack:** Go 1.26 · Gin · PostgreSQL 17 (pgx, sqlc, golang-migrate) · Redis 7 · Next.js · Docker Compose · Prometheus/Grafana

## 1. Architecture

```
Next.js console / Postman / services (API key)
   │  HTTPS + JSON
Gin middleware: request-id → recovery → log → metrics → security headers → CORS → body limit
   → authenticate (JWT | API key) → rate limit → idempotency → authz.Require(permission)
Module (auth, tenant, user, role, invitation, apikey, audit):  handler → service → repository
   │ pgxpool (sqlc, type-safe SQL)                  │ Redis (pipelined)
PostgreSQL: source of truth                      permission/session cache, rate limits, idempotency
```

* **Clean architecture per module.** Handlers bind and validate. Services hold the rules and
  return typed `apperr` errors, mapped to HTTP codes in one place. Repositories are small
  interfaces implemented by sqlc code, which in-memory fakes replace in unit tests.
* **Transactions.** `database.Tx[R]` hands a service a transaction-bound repository. Every change
  and its **audit row commit atomically**. Errors share one envelope:
  `{"error":{"code","message","details","request_id"}}`.

## 2. Tenant isolation strategy

The data model is a shared schema with a `tenant_id` column, as the assignment specifies. Four layers enforce isolation:

1. **Tenant from the token only.** It comes from the JWT `tid` claim or the API key, never from the URL or body.
2. **Every tenant query filters by `tenant_id`.** Another tenant's row is simply "not found",
   returning **404**, indistinguishable from a non-existent id.
3. **The database refuses cross-tenant links.** Composite FKs `(tenant_id, role_id) → roles(tenant_id, id)`
   and `(tenant_id, user_id) → tenant_memberships` block mixing tenants even if code has a bug.
4. **Tests prove it.** 15 endpoints are called with another tenant's ids and must return 404. Audit
   scoping, API-key binding and suspension are also tested.

Users are **global identities**, linked to tenants through `tenant_memberships`, so one person can
join many tenants. Soft delete happens per tenant (the membership) or globally (by a platform admin).

## 3. RBAC and token design

* **Permissions:** a fixed `resource:action` catalogue (21 codes, seeded). **Roles are
  tenant-defined.** Each tenant has a protected *Owner* role that always holds every permission
  and must keep at least one active holder. A user's permissions are the union of their roles.
* **Escalation guard.** Nobody can add or remove a permission they don't hold, whether through a
  role, an assignment, an invitation or an API key.
* **Access token:** a 15-minute HS256 JWT with `sub`, `tid`, `sid`, `scope` and a `kid` header
  for key rotation. Permissions are **not** in the token; they are resolved per request, so
  revocation is immediate.
* **Refresh token:** 256-bit opaque, stored as SHA-256, valid 7 days, **rotated on each use**.
  Reusing a spent token is treated as theft and revokes the session.
* **Sessions** live in Postgres and are cached in Redis. Logout, password change, force-logout
  and suspension therefore cut access instantly.
* **401 vs 403.** Authentication returns 401 for an invalid or expired token, a revoked session, a
  suspended tenant or a removed membership. `authz.Require` returns 403 with `missing_permissions`.
* **Hardening:**
    - bcrypt (cost 12), with timing-safe login that prevents user enumeration
    - lockout after 5 failed attempts
    - per-tenant password policy; the strictest one applies to users in several tenants
    - TOTP 2FA: AES-GCM-encrypted secret, replay protection, backup codes
    - Redis rate limits
    - append-only audit log, enforced by a trigger

## 4. Scaling approach

* **Stateless API.** Replicas scale horizontally. Sessions, rate limits, idempotency and caches are in Redis.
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
* **Measured with k6:** ~970 req/s, 0 % errors, read p95 143 ms at 100 concurrent users, on
  **one 2-vCPU VM shared with Postgres, Redis and Grafana**. Cache hit ratio was 100 %.
* **Observable:** Prometheus RED metrics per route, DB-pool saturation and cache hit ratio, a
  Grafana dashboard, and JSON logs whose request id also appears in error bodies and audit rows.

## 5. Key trade-offs

| Decision | Benefit | Cost / mitigation |
|---|---|---|
| Shared schema + `tenant_id` | One migration path, cheap tenants | Relies on query discipline; mitigated by composite FKs and tests (RLS planned) |
| Permissions resolved per request, not in the JWT | Instant revocation, small tokens | 2 Redis round trips per request |
| HS256 JWT with `kid` rotation | Simple, single issuer | Other services need the secret; use EdDSA + JWKS if they must verify |
| Global accounts, per-tenant membership | One password and 2FA across tenants | E-mail/password editable only by the user or a platform admin |
| Audit and change in one transaction; e-mails sent after commit | Audit never lost or invented; no I/O in transactions | An e-mail can be lost on a crash; an outbox would fix it |

## 6. Next steps

1. Postgres **Row-Level Security** (`SET LOCAL app.tenant_id`) as a fourth isolation wall.
2. **Transactional outbox** for e-mails and audit streaming to a SIEM; **monthly partitions** for `audit_logs`.
3. **Read replicas, PgBouncer**, Redis HA; httpOnly-cookie BFF for the web console.
4. **EdDSA + JWKS**, SSO (OIDC/SAML), passkeys; **OpenTelemetry** tracing; Helm chart.
5. SCIM provisioning and role templates for enterprise tenants.
