# Database ER diagram

PostgreSQL 17, 16 tables, created by [`000001_init_schema`](../migrations/000001_init_schema.up.sql) (core, 10 tables) and [`000003_additional_features`](../migrations/000003_additional_features.up.sql) (extras: 6 tables plus extra columns).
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
    users   ||--o{ password_reset_tokens : requests
    users   ||--o{ user_backup_codes : "MFA recovery"
    tenants ||--o{ invitations : sends
    invitations ||--o{ invitation_roles : "grants on accept"
    roles   ||--o{ invitation_roles : ""
    tenants ||--o{ api_keys : issues
    api_keys ||--o{ api_key_permissions : "limited to"
    permissions ||--o{ api_key_permissions : ""
    tenants |o..o{ audit_logs : "tenant_id (no FK, survives deletes)"

    tenants {
        uuid id PK
        text name
        text code UK "login code, slug"
        text status "active | suspended"
        int password_min_length
        bool password_require_upper_lower_number_symbol
        bool require_mfa
        int version "optimistic locking"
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
        bool mfa_enabled
        text mfa_secret_enc "AES-256-GCM"
        int failed_login_count
        timestamptz locked_until
        timestamptz deleted_at "global soft delete"
        int version
    }
    tenant_memberships {
        uuid tenant_id PK,FK
        uuid user_id PK,FK
        text status "active | disabled"
        uuid created_by FK
        timestamptz deleted_at "per-tenant soft delete"
        int version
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
        int version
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
        bool mfa_verified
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
    password_reset_tokens {
        uuid id PK
        uuid user_id FK
        text token_hash UK
        timestamptz expires_at
        timestamptz used_at
    }
    user_backup_codes {
        uuid id PK
        uuid user_id FK
        text code_hash "bcrypt"
        timestamptz used_at
    }
    invitations {
        uuid id PK
        uuid tenant_id FK
        citext email "one open invite per tenant+email"
        text token_hash UK
        uuid invited_by FK
        timestamptz expires_at
        timestamptz accepted_at
        timestamptz revoked_at
    }
    invitation_roles {
        uuid tenant_id
        uuid invitation_id PK
        uuid role_id PK
    }
    api_keys {
        uuid id PK
        uuid tenant_id FK
        text name
        text prefix "shown in UI"
        text key_hash UK "SHA-256"
        timestamptz expires_at
        timestamptz last_used_at
        timestamptz revoked_at
    }
    api_key_permissions {
        uuid api_key_id PK,FK
        smallint permission_id PK,FK
    }
    audit_logs {
        bigint id PK "cursor for pagination"
        uuid tenant_id "NULL = platform event"
        text actor_type "user | api_key | anonymous"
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
| Cross-tenant links impossible | `user_roles` has composite FKs `(tenant_id, user_id) → tenant_memberships` and `(tenant_id, role_id) → roles(tenant_id, id)`. The same pattern applies to `invitation_roles`. A role from tenant A can never be assigned inside tenant B, even if application code had a bug. |
| Tenant-scoped queries are index-only | Every tenant-owned index starts with `tenant_id`, for example `(tenant_id, created_at DESC)`, `(tenant_id, role_id)`, `(tenant_id, action, id DESC)`. |
| Case-insensitive unique e-mail | `citext` plus a partial unique index `WHERE deleted_at IS NULL`, so an address can be reused after a global soft delete. |
| Role names unique per tenant | `UNIQUE (tenant_id, lower(name))` |
| Exactly one Owner role per tenant | Partial unique index `ON roles (tenant_id) WHERE is_owner` |
| One open invitation per person | Partial unique index on `(tenant_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL` |
| Fast substring search | `pg_trgm` GIN indexes on `users.email` and `users.full_name` |
| Audit log is append-only | A trigger rejects `UPDATE` and `DELETE` on `audit_logs`. |
| No plaintext secrets | Only SHA-256 hashes of tokens and keys are stored, plus bcrypt password hashes and AES-GCM-encrypted TOTP seeds. |
