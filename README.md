# Multi-Tenant User Management System

[![CI](https://github.com/SadhnaSagar/multi-tenant-user-management-system/actions/workflows/ci.yml/badge.svg)](https://github.com/SadhnaSagar/multi-tenant-user-management-system/actions/workflows/ci.yml)

A production-style multi-tenant user management platform in **Go + PostgreSQL**. Organizations (tenants)
manage their own users, roles and permissions; one person can belong to several organizations. It includes
tenant-scoped JWT authentication, RBAC, strict tenant isolation and audit logging.

| | |
|---|---|
| **Design document** | [docs/DESIGN.md](docs/DESIGN.md) ([PDF](docs/DESIGN.pdf)): architecture, isolation, RBAC & tokens, scaling, trade-offs |
| **ER diagram** | [docs/ER_DIAGRAM.md](docs/ER_DIAGRAM.md) ([PNG](docs/er-diagram.png), [PDF](docs/er-diagram.pdf)) |
| **API docs** | Swagger UI at `http://localhost:8080/swagger/index.html` · [OpenAPI spec](docs/swagger/swagger.yaml) · [Postman collection](docs/postman/collection.json) |

> **Branches:** `main` contains exactly what the assignment asks for (plus production basics).
> The [`additional-feature`](https://github.com/SadhnaSagar/Multi-Tenant-User-Management-System/tree/additional-feature) branch adds extras on top: 2FA, invitations,
> API keys, session management, lockout, password reset, CSV import/export, idempotency keys, ETags,
> a Next.js admin console, Grafana and a k6 load test.
> Compare them: [`main...additional-feature`](https://github.com/SadhnaSagar/Multi-Tenant-User-Management-System/compare/main...additional-feature).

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

**Production basics**
- Refresh-token rotation with **reuse (theft) detection**; logout, switch organization, `GET /me`.
- **Privilege-escalation guard:** nobody can grant permissions they don't hold.
- Protected Owner role; the "last owner" can't be removed.
- Platform super-admin APIs for organizations, users and the global audit log.
- Redis-cached permissions with instant invalidation; Redis rate limits on login and per caller.
- Structured JSON logs with request ids, `/healthz`, `/readyz`, Prometheus `/metrics`, graceful shutdown,
  security headers, CORS, and CI (lint, tests, Docker build).

## Quick start (Docker)

Requirements: Docker with Compose v2.

```bash
git clone https://github.com/SadhnaSagar/multi-tenant-user-management-system.git
cd multi-tenant-user-management-system
docker compose up -d --build
```

Compose builds the API image, migrates the database, loads demo data and starts Postgres, Redis and the API.
Open Swagger UI at http://localhost:8080/swagger/index.html.

Stop with `docker compose down`. Use `docker compose down -v` to also delete the data.

### Demo accounts

Password for every demo user: **`Passw0rd!`**

| E-mail | Organization code | Role | What to try |
|---|---|---|---|
| `owner@neosofttech.test` | `neosofttech` | Owner | Everything, including the role matrix |
| `admin@neosofttech.test` | `neosofttech` | Admin | Users, role assignment, audit; no role editing |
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
| Auth | `POST /auth/login` · `/auth/refresh` · `/auth/logout` · `/auth/switch-tenant` | public / user |
| Me | `GET/PATCH /me` · `PUT /me/password` | user |
| Organization | `GET/PATCH /tenant` | `tenant:read` / `tenant:update` |
| Users | `GET/POST /users` · `GET/PATCH/DELETE /users/{id}` | `user:*` |
| Roles | `GET/POST /roles` · `GET /roles/matrix` · `GET/PATCH/DELETE /roles/{id}` · `PUT /roles/{id}/permissions` | `role:*` |
| Assignments | `GET/PUT /users/{id}/roles` · `POST/DELETE /users/{id}/roles/{roleId}` | `role:assign` |
| Permissions | `GET /permissions` | `permission:read` |
| Audit | `GET /audit-logs` | `audit:read` |
| Platform | `/platform/tenants[/{id}[/status]]` · `/platform/users[/{id}[/password]]` · `/platform/audit-logs` | platform admin |
| Ops | `GET /healthz` · `/readyz` · `/metrics` · `/swagger/*` | public |

The 13 permission codes: `tenant:read`, `tenant:update`, `user:create`, `user:read`, `user:update`,
`user:delete`, `role:create`, `role:read`, `role:update`, `role:delete`, `role:assign`, `permission:read`,
`audit:read`.

Creating a user whose e-mail already has an account adds that account to your organization (their
password is unchanged); if they are already a member you get **409 ALREADY_MEMBER**.

Conventions: lists return `{data, pagination:{page,limit,total,total_pages}}` (page/limit, maximum 100).
Audit logs use cursor paging (`next_cursor`). Errors use one envelope:
`{"error":{"code","message","details","request_id"}}`.

## Local development (without Docker for the API)

Requirements: Go 1.26+ and Docker (for Postgres and Redis).

```bash
cp .env.example .env
make deps          # Postgres and Redis in Docker
make migrate-up
make seed
make run           # API on :8080
```

Other targets: `make test`, `make test-integration`, `make cover`, `make lint`, `make sqlc`, `make swagger`.

## Testing

| Suite | Command | What it covers |
|---|---|---|
| Unit | `make test` | Password policy, JWT (expiry, `alg:none`, tampering, key rotation), permission sets, escalation guard, role/user service rules with in-memory fakes, HTTP helpers |
| Integration | `make test-integration` | Real Postgres + Redis via **testcontainers**; 22 tests incl. **cross-tenant 404s on 10 endpoints**, 401 vs 403, refresh-token reuse, instant permission revocation, suspension, audit scoping, owner rules |

CI (GitHub Actions) runs lint (golangci-lint), checks that sqlc and Swagger output are up to date, runs unit and
integration tests with `-race`, and builds the Docker image.

## Project structure

The code follows **MVC**: `router → controller → model → database`.

```
main.go                  entry point: serve | migrate up|down | seed | healthcheck
router/router.go         all API endpoints, their middleware and required permission
controller/              the APIs + business rules, one file per area:
  auth.go                  login, refresh, logout, switch tenant, me, change password
  tenant.go user.go role.go audit.go platform.go
model/                   data layer: *.sql.go generated by sqlc from db/queries,
                         database.go = connection pool + transactions
db/
  migrations/            golang-migrate SQL, up and down (embedded in the binary)
  queries/               SQL queries sqlc turns into model functions (auth.sql, user.sql, ...)
  migrate.go             applies the migrations
middleware/              authentication (401), permission check (403), rate limit,
                         request id, logging, CORS, security headers
config/                  settings from environment variables
utils/                   apperr (errors), httpx (responses, pagination), security (bcrypt),
                         token (JWT), authz (permissions + Redis cache), cache, logger, metrics
seed/                    demo data
tests/integration/       end-to-end API tests (testcontainers)
docs/                    design doc, ER diagram, Swagger, Postman
```

## Configuration

All settings come from environment variables. See [.env.example](.env.example) for the full list with defaults.
In production, set at least `APP_ENV=production`, a random `JWT_SECRET` (32+ bytes), `DATABASE_URL`,
`REDIS_ADDR` and `CORS_ALLOWED_ORIGINS`. The service refuses to start with invalid configuration.
