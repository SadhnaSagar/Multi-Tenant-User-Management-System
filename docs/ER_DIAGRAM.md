# Database ER diagram

PostgreSQL 17, 10 tables, created by [`migrations/000001_init_schema.up.sql`](../migrations/000001_init_schema.up.sql).
A rendered image is in [`er-diagram.png`](er-diagram.png) and [`er-diagram.pdf`](er-diagram.pdf).

```mermaid
erDiagram
    tenants ||--o{ tenant_memberships : "has members"
    users   ||--o{ tenant_memberships : "belongs to"
    tenants ||--o{ roles : defines
    roles   ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : "granted by"
    tenant_memberships ||--o{ user_roles : "(tenant_id, user_id)"
    roles   ||--o{ user_roles : "(tenant_id, role_id)"
    users   ||--o{ sessions : opens
    tenants ||--o{ sessions : "scoped to"
    sessions ||--o{ refresh_tokens : rotates
    tenants |o..o{ audit_logs : "tenant_id (no FK, survives deletes)"

    tenants {
        uuid id PK
        text name
        text code UK "login code, slug"
        text status "active | suspended"
        timestamptz created_at
        timestamptz updated_at
    }
    users {
        uuid id PK
        citext email UK "unique while not deleted"
        text full_name
        text password_hash "bcrypt"
        bool is_platform_admin
        text status "active | disabled"
        timestamptz deleted_at "global soft delete"
    }
    tenant_memberships {
        uuid tenant_id PK,FK
        uuid user_id PK,FK
        text status "active | disabled"
        uuid created_by FK
        timestamptz deleted_at "per-tenant soft delete"
    }
    permissions {
        smallint id PK
        text code UK "resource:action"
        text resource
        text action
        text description
    }
    roles {
        uuid id PK
        uuid tenant_id FK "UNIQUE(tenant_id, id)"
        text name "UNIQUE(tenant_id, lower(name))"
        text description
        bool is_owner "one per tenant, protected"
    }
    role_permissions {
        uuid role_id PK,FK
        smallint permission_id PK,FK
    }
    user_roles {
        uuid tenant_id PK
        uuid user_id PK
        uuid role_id PK
        uuid assigned_by FK
    }
    sessions {
        uuid id PK
        uuid user_id FK
        uuid tenant_id FK "NULL = platform session"
        text user_agent
        text ip_address
        timestamptz expires_at
        timestamptz revoked_at
        text revoked_reason
    }
    refresh_tokens {
        uuid id PK
        uuid session_id FK
        text token_hash UK "SHA-256"
        timestamptz expires_at
        timestamptz used_at "set on rotation"
    }
    audit_logs {
        bigint id PK "cursor for pagination"
        uuid tenant_id "NULL = platform event"
        text actor_type "user | system | anonymous"
        uuid actor_id
        text actor_email
        text action "e.g. role.permissions_changed"
        text target_type
        text target_id
        jsonb metadata "changes, reasons"
        text ip_address
        text request_id
        timestamptz created_at
    }
```

## Key constraints and indexes

| Concern | How the schema enforces it |
|---|---|
| Cross-tenant links impossible | `user_roles` has composite FKs `(tenant_id, user_id) → tenant_memberships` and `(tenant_id, role_id) → roles(tenant_id, id)`. A role from tenant A can never be assigned inside tenant B, even if application code had a bug. |
| Tenant-scoped queries are index-only | Every tenant-owned index starts with `tenant_id`, for example `(tenant_id, created_at DESC)`, `(tenant_id, role_id)`, `(tenant_id, action, id DESC)`. |
| Case-insensitive unique e-mail | `citext` plus a partial unique index `WHERE deleted_at IS NULL`, so an address can be reused after a global soft delete. |
| Role names unique per tenant | `UNIQUE (tenant_id, lower(name))` |
| Exactly one Owner role per tenant | Partial unique index `ON roles (tenant_id) WHERE is_owner` |
| Fast substring search | `pg_trgm` GIN indexes on `users.email` and `users.full_name` |
| Audit log is append-only | A trigger rejects `UPDATE` and `DELETE` on `audit_logs`. |
| No plaintext secrets | Passwords are bcrypt hashes; refresh tokens are stored only as SHA-256 hashes. |
