# Multi-Tenant User Management System

[![CI](https://github.com/SadhnaSagar/multi-tenant-user-management-system/actions/workflows/ci.yml/badge.svg)](https://github.com/SadhnaSagar/multi-tenant-user-management-system/actions/workflows/ci.yml)

A production-style multi-tenant user management platform in **Go + PostgreSQL**. Organizations (tenants)
manage their own users, roles and permissions; one person can belong to several organizations. It includes
tenant-scoped JWT authentication, RBAC, strict tenant isolation, audit logging, and a Next.js admin console.

| | |
|---|---|
| **Design document** | [docs/DESIGN.md](docs/DESIGN.md) ([PDF](docs/DESIGN.pdf)): architecture, isolation, RBAC & tokens, scaling, trade-offs |
| **ER diagram** | [docs/ER_DIAGRAM.md](docs/ER_DIAGRAM.md) ([PNG](docs/er-diagram.png), [PDF](docs/er-diagram.pdf)) |
| **API docs** | Swagger UI at `http://localhost:8080/swagger/index.html` · [OpenAPI spec](docs/swagger/swagger.yaml) · [Postman collection](docs/postman/collection.json) |
| **Load test** | [tests/load/RESULTS.md](tests/load/RESULTS.md): ~970 req/s, 0 % errors on a 2-vCPU VM |

> **Branches:** this is the `additional-feature` branch: everything on
> [`main`](https://github.com/SadhnaSagar/Multi-Tenant-User-Management-System/tree/main) (the assignment scope) plus the
> extras listed under *Beyond the assignment*. The extra schema is a separate migration,
> `000003_additional_features`, so migrations 000001–000002 are identical on both branches.
> See the difference: [`main...additional-feature`](https://github.com/SadhnaSagar/Multi-Tenant-User-Management-System/compare/main...additional-feature).

![Role and permission matrix](docs/screenshots/roles-matrix.png)

## Features

**Assignment scope**
- **Organizations:** create, list, rename, suspend or activate (platform super-admin); each has a unique code.
- **Users:** create, update, soft-delete, list with search, filters, sort and pagination; one account can belong to many organizations.
- **Roles:** tenant-specific roles; several roles per user per tenant.
- **Permissions:** `resource:action` (e.g. `user:create`) mapped to roles (RBAC).
- **Authentication:** e-mail + password + organization code, bcrypt, JWT access token + rotating refresh token, scoped to one tenant.
- **Authorization:** middleware validates the token and checks permissions. **401** means not authenticated, **403** means not allowed.
- **Tenant isolation:** shared schema with `tenant_id`, tenant taken from the token only. Cross-tenant access returns **404**.
- **Audit logs:** logins, user, role, assignment and permission changes, with actor, action, target, timestamp, IP and request id.

**Beyond the assignment**
- Two-factor authentication (TOTP + QR code + backup codes); organizations can enforce it.
- Session management: list devices, sign out one or all, admin force-logout. Revocation is instant.
- Refresh-token rotation with **reuse (theft) detection**.
- Account lockout after repeated failures, and a per-organization password policy.
- E-mail **invitations** and **forgot/reset password** (Mailpit inbox for local dev).
- **Privilege-escalation guard:** nobody can grant permissions they don't hold.
- Protected Owner role; the "last owner" can't be removed.
- **API keys** for machine-to-machine access, with scoped permissions.
- **CSV import** (bulk invitations with a per-row report) and **CSV export** of users and audit logs.
- **Idempotency keys** (safe retries) and **ETag optimistic locking** (HTTP 412 on conflicting edits).
- Organization dashboard stats, role cloning, a role × permission matrix, and `POST /authz/check`.
- Prometheus metrics, a Grafana dashboard, a k6 load test, and structured logs with request ids.
- Next.js admin console with a permission-aware UI.

## Quick start (Docker)

Requirements: Docker with Compose v2.

```bash
git clone https://github.com/SadhnaSagar/multi-tenant-user-management-system.git
cd multi-tenant-user-management-system
docker compose up -d --build
```

Compose builds the images, migrates the database, loads demo data, and starts everything:

| Service | URL |
|---|---|
| Admin console (Next.js) | http://localhost:3000 |
| API + Swagger UI | http://localhost:8080/swagger/index.html |
| Mailpit (captured e-mails) | http://localhost:8025 |
| Grafana dashboard | http://localhost:3001 (admin / admin) |
| Prometheus | http://localhost:9090 |

Stop with `docker compose down`. Use `docker compose down -v` to also delete the data.

### Demo accounts

Password for every demo user: **`Passw0rd!`**

| E-mail | Organization code | Role | What to try |
|---|---|---|---|
| `owner@neosofttech.test` | `neosofttech` | Owner | Everything, including the role matrix |
| `admin@neosofttech.test` | `neosofttech` | Admin | Users, invitations, audit; no role editing |
| `manager@neosofttech.test` | `neosofttech` | Manager | Insert, update and read users; **delete returns 403** |
| `ravi@example.test` | `neosofttech` or `airtel` | Admin in NeoSoft Technologies, Manager in Airtel | Switch organization |
| `owner@airtel.test` | `airtel` | Owner | Request a NeoSoft Technologies user id: **404** |
| `admin@platform.local` / `Admin@12345` | *(leave empty)* | Platform super-admin | Create or suspend organizations |

Demo organizations: **NeoSoft Technologies** (`neosofttech`), **Airtel** (`airtel`), **InfoBeans** (`infobeans`),
**Wipro** (`wipro`) and **Tutree Technologies** (`tutree`). Each of Airtel, InfoBeans, Wipro and Tutree Technologies has
`owner@<code>.test` (Owner) and `manager@<code>.test` (Manager).

Admin and Manager are **example data**, not built-in roles. Each organization creates its own roles.

## Try it with curl

```bash
API=http://localhost:8080/api/v1
login() { curl -s $API/auth/login -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"Passw0rd!\",\"tenant_code\":\"$2\"}" | jq -r .data.access_token; }

MANAGER=$(login manager@neosofttech.test neosofttech)
AIRTEL=$(login owner@airtel.test airtel)

curl -s $API/users -H "Authorization: Bearer $MANAGER" | jq '.pagination'        # 200
ID=$(curl -s "$API/users?search=staff1" -H "Authorization: Bearer $MANAGER" | jq -r '.data[0].id')
curl -s -X DELETE $API/users/$ID -H "Authorization: Bearer $MANAGER" | jq .error   # 403 FORBIDDEN, missing user:delete
curl -s $API/users/$ID -H "Authorization: Bearer $AIRTEL" | jq .error             # 404 NOT_FOUND (other tenant)
curl -s $API/users | jq .error                                                    # 401 UNAUTHORIZED
```

For the full API, import [`docs/postman/collection.json`](docs/postman/collection.json) into Postman and run **Auth → Log in**
first. The token is captured into `{{accessToken}}` automatically.

## API overview (`/api/v1`)

| Area | Endpoints | Permission |
|---|---|---|
| Auth | `POST /auth/login` · `/auth/login/mfa` · `/auth/refresh` · `/auth/logout` · `/auth/switch-tenant` · `/auth/password/forgot` · `/auth/password/reset` | public / user |
| Invitations (public) | `GET /auth/invitations/{token}` · `POST /auth/invitations/accept` | public |
| Me | `GET/PATCH /me` · `PUT /me/password` · `GET /me/permissions` · `GET/DELETE /me/sessions[/{id}]` · `POST /me/mfa/{setup,enable,disable}` · `POST /authz/check` | user |
| Organization | `GET/PATCH /tenant` · `GET /tenant/stats` | `tenant:read` / `tenant:update` |
| Users | `GET/POST /users` · `GET/PATCH/DELETE /users/{id}` · `GET /users/export` · `POST /users/import` · `GET/DELETE /users/{id}/sessions` | `user:*`, `invitation:create`, `session:*` |
| Roles | `GET/POST /roles` · `GET /roles/matrix` · `GET/PATCH/DELETE /roles/{id}` · `PUT /roles/{id}/permissions` · `POST /roles/{id}/clone` | `role:*` |
| Assignments | `GET/PUT /users/{id}/roles` · `POST/DELETE /users/{id}/roles/{roleId}` | `role:assign` |
| Permissions | `GET /permissions` | `permission:read` |
| Invitations | `GET/POST /invitations` · `DELETE /invitations/{id}` · `POST /invitations/{id}/resend` | `invitation:*` |
| API keys | `GET/POST /api-keys` · `DELETE /api-keys/{id}` | `apikey:*` (users only) |
| Audit | `GET /audit-logs` · `GET /audit-logs/export` | `audit:read` |
| Platform | `/platform/tenants[/{id}[/status]]` · `/platform/users[/{id}[/password,/unlock]]` · `/platform/audit-logs` | platform admin |
| Ops | `GET /healthz` · `/readyz` · `/metrics` · `/swagger/*` | public |

Conventions: lists return `{data, pagination:{page,limit,total,total_pages}}` (page/limit, maximum 100).
Audit logs use cursor paging (`next_cursor`). Errors use one envelope:
`{"error":{"code","message","details","request_id"}}`. Send `Idempotency-Key` on POSTs to make retries safe,
and `If-Match: <ETag>` on PATCH/PUT for optimistic locking.

## Local development (without Docker for the API)

Requirements: Go 1.26+, Docker (for Postgres/Redis/Mailpit), Node 22 (for the UI).

```bash
cp .env.example .env
make deps          # Postgres, Redis, Mailpit in Docker
make migrate-up
make seed
make run           # API on :8080
cd web && npm install && npm run dev   # UI on :3000
```

Other targets: `make test`, `make test-integration`, `make cover`, `make lint`, `make sqlc`, `make swagger`, `make loadtest`.

## Testing

| Suite | Command | What it covers |
|---|---|---|
| Unit | `make test` | Password policy, AES-GCM, JWT (expiry, `alg:none`, tampering, key rotation), permission sets, escalation guard, role/user service rules with in-memory fakes, HTTP helpers |
| Integration (70 % combined coverage) | `make test-integration` | Real Postgres + Redis via **testcontainers**; 34 tests incl. **cross-tenant 404s on 15 endpoints**, 401 vs 403, refresh-token reuse, instant permission revocation, lockout, 2FA, invitations, password reset, suspension, API keys, idempotency, ETags, CSV |
| Load | `make loadtest` | k6 mixed traffic incl. 403/404 assertions under load ([results](tests/load/RESULTS.md)) |

CI (GitHub Actions) runs lint (golangci-lint), checks that sqlc and Swagger output are up to date, runs unit and
integration tests with `-race`, builds the UI, and builds both Docker images.

## Project structure

The code follows **MVC**: `router → controller → model → database`.

```
main.go                  entry point: serve | migrate up|down | seed | healthcheck
router/router.go         all API endpoints, their middleware and required permission
controller/              the APIs + business rules, one file per area:
  auth.go                  login, 2FA, refresh, logout, sessions, password reset, me
  tenant.go user.go role.go invitation.go apikey.go audit.go platform.go
model/                   data layer: *.sql.go generated by sqlc from db/queries,
                         database.go = connection pool + transactions
db/
  migrations/            golang-migrate SQL, up and down (embedded): 000001 schema,
                         000002 permissions, 000003 extras
  queries/               SQL queries sqlc turns into model functions (auth.sql, user.sql, ...)
  migrate.go             applies the migrations
middleware/              authentication (JWT or API key → 401), permission check (403),
                         rate limit, idempotency keys, request id, logging, CORS, security headers
config/                  settings from environment variables
utils/                   apperr (errors), httpx (responses, pagination), security (bcrypt,
                         AES-GCM, backup codes), token (JWT), authz (permissions + Redis cache),
                         mailer, cache, logger, metrics
seed/                    demo data
web/                     Next.js admin console
tests/integration/       end-to-end API tests (testcontainers)
tests/load/              k6 script + results
deploy/                  Prometheus & Grafana provisioning
docs/                    design doc, ER diagram, Swagger, Postman, screenshots
```

## Configuration

All settings come from environment variables. See [.env.example](.env.example) for the full list with defaults.
In production, set at least `APP_ENV=production`, a random `JWT_SECRET` (32+ bytes), a random
`DATA_ENCRYPTION_KEY` (`openssl rand -base64 32`), `DATABASE_URL`, `REDIS_ADDR`, SMTP settings and
`CORS_ALLOWED_ORIGINS`. The service refuses to start with invalid configuration.

## Screenshots

| | |
|---|---|
| ![Sign in](docs/screenshots/login.png) | ![Overview](docs/screenshots/overview.png) |
| ![People (Manager view)](docs/screenshots/people.png) | ![Two-factor setup](docs/screenshots/two-factor.png) |
