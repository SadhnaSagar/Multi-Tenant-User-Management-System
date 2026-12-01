-- =============================================================================
-- Multi-tenant user management: core schema
--
-- Isolation model: shared database + shared schema. Every tenant-owned row
-- carries tenant_id, every tenant-scoped index starts with tenant_id, and
-- composite foreign keys (tenant_id, x_id) make it impossible at the database
-- level to link rows that belong to different tenants.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pg_trgm; -- fast ILIKE '%term%' search on large user tables

-- Generic trigger: keep updated_at current.
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- Tenants (organizations) + their security settings
-- -----------------------------------------------------------------------------
CREATE TABLE tenants (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                     text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 200),
    code                     text        NOT NULL CHECK (code ~ '^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$'),
    status                   text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    -- Per-tenant password policy and MFA enforcement
    password_min_length      int         NOT NULL DEFAULT 8 CHECK (password_min_length BETWEEN 8 AND 128),
    password_require_upper   boolean     NOT NULL DEFAULT true,
    password_require_lower   boolean     NOT NULL DEFAULT true,
    password_require_number  boolean     NOT NULL DEFAULT true,
    password_require_symbol  boolean     NOT NULL DEFAULT false,
    require_mfa              boolean     NOT NULL DEFAULT false,
    version                  int         NOT NULL DEFAULT 1,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_code_key ON tenants (code);
CREATE INDEX tenants_status_created_idx ON tenants (status, created_at DESC);
CREATE TRIGGER tenants_updated_at BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- -----------------------------------------------------------------------------
-- Users: one global identity per person (a person may join many tenants)
-- -----------------------------------------------------------------------------
CREATE TABLE users (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    email                citext      NOT NULL CHECK (char_length(email) BETWEEN 3 AND 320),
    full_name            text        NOT NULL CHECK (char_length(full_name) BETWEEN 1 AND 200),
    password_hash        text        NOT NULL,
    is_platform_admin    boolean     NOT NULL DEFAULT false,
    status               text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    -- MFA (TOTP). The secret is encrypted at rest with AES-256-GCM.
    mfa_enabled          boolean     NOT NULL DEFAULT false,
    mfa_secret_enc       text,
    -- Brute-force protection
    failed_login_count   int         NOT NULL DEFAULT 0,
    locked_until         timestamptz,
    password_changed_at  timestamptz NOT NULL DEFAULT now(),
    last_login_at        timestamptz,
    deleted_at           timestamptz,
    version              int         NOT NULL DEFAULT 1,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
-- An e-mail can be reused once the previous account is (globally) soft-deleted.
CREATE UNIQUE INDEX users_email_active_key ON users (email) WHERE deleted_at IS NULL;
CREATE INDEX users_email_trgm_idx ON users USING gin ((email::text) gin_trgm_ops);
CREATE INDEX users_full_name_trgm_idx ON users USING gin (full_name gin_trgm_ops);
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE user_backup_codes (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   text        NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_backup_codes_user_idx ON user_backup_codes (user_id) WHERE used_at IS NULL;

-- -----------------------------------------------------------------------------
-- Tenant memberships: user <-> tenant (soft-deletable per tenant)
-- -----------------------------------------------------------------------------
CREATE TABLE tenant_memberships (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_by  uuid        REFERENCES users (id) ON DELETE SET NULL,
    deleted_at  timestamptz,
    version     int         NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX tenant_memberships_user_idx ON tenant_memberships (user_id) WHERE deleted_at IS NULL;
CREATE INDEX tenant_memberships_tenant_created_idx ON tenant_memberships (tenant_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE TRIGGER tenant_memberships_updated_at BEFORE UPDATE ON tenant_memberships
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- -----------------------------------------------------------------------------
-- RBAC: global permission catalogue, tenant-specific roles
-- -----------------------------------------------------------------------------
CREATE TABLE permissions (
    id           smallint    PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    code         text        NOT NULL UNIQUE CHECK (code ~ '^[a-z_]+:[a-z_]+$'),
    resource     text        NOT NULL,
    action       text        NOT NULL,
    description  text        NOT NULL,
    UNIQUE (resource, action)
);

CREATE TABLE roles (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 100),
    description  text        NOT NULL DEFAULT '',
    -- The bootstrap "Owner" role: always holds every permission, cannot be deleted,
    -- and the tenant must always keep at least one active owner.
    is_owner     boolean     NOT NULL DEFAULT false,
    version      int         NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX roles_tenant_name_key ON roles (tenant_id, lower(name));
CREATE UNIQUE INDEX roles_tenant_owner_key ON roles (tenant_id) WHERE is_owner;
CREATE TRIGGER roles_updated_at BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE role_permissions (
    role_id        uuid     NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_id  smallint NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);
CREATE INDEX role_permissions_permission_idx ON role_permissions (permission_id);

-- Role assignments. The composite foreign keys guarantee that both the
-- membership and the role belong to the same tenant.
CREATE TABLE user_roles (
    tenant_id    uuid        NOT NULL,
    user_id      uuid        NOT NULL,
    role_id      uuid        NOT NULL,
    assigned_by  uuid        REFERENCES users (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_memberships (tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX user_roles_tenant_role_idx ON user_roles (tenant_id, role_id);

-- -----------------------------------------------------------------------------
-- Sessions + rotating refresh tokens
-- -----------------------------------------------------------------------------
CREATE TABLE sessions (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tenant_id       uuid        REFERENCES tenants (id) ON DELETE CASCADE, -- NULL = platform session
    user_agent      text        NOT NULL DEFAULT '',
    ip_address      text        NOT NULL DEFAULT '',
    mfa_verified    boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_used_at    timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    revoked_reason  text
);
CREATE INDEX sessions_user_active_idx ON sessions (user_id, created_at DESC) WHERE revoked_at IS NULL;
CREATE INDEX sessions_tenant_user_active_idx ON sessions (tenant_id, user_id) WHERE revoked_at IS NULL;

CREATE TABLE refresh_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id  uuid        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    token_hash  text        NOT NULL UNIQUE,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz, -- set when rotated; presenting a used token = reuse attack
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);

-- -----------------------------------------------------------------------------
-- Password reset tokens
-- -----------------------------------------------------------------------------
CREATE TABLE password_reset_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  text        NOT NULL UNIQUE,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX password_reset_tokens_user_idx ON password_reset_tokens (user_id);

-- -----------------------------------------------------------------------------
-- Invitations
-- -----------------------------------------------------------------------------
CREATE TABLE invitations (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    email        citext      NOT NULL,
    full_name    text        NOT NULL DEFAULT '',
    token_hash   text        NOT NULL UNIQUE,
    invited_by   uuid        REFERENCES users (id) ON DELETE SET NULL,
    expires_at   timestamptz NOT NULL,
    accepted_at  timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);
-- Only one open invitation per e-mail per tenant.
CREATE UNIQUE INDEX invitations_tenant_email_open_key ON invitations (tenant_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX invitations_tenant_created_idx ON invitations (tenant_id, created_at DESC);

CREATE TABLE invitation_roles (
    tenant_id      uuid NOT NULL,
    invitation_id  uuid NOT NULL,
    role_id        uuid NOT NULL,
    PRIMARY KEY (invitation_id, role_id),
    FOREIGN KEY (tenant_id, invitation_id) REFERENCES invitations (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id) ON DELETE CASCADE
);

-- -----------------------------------------------------------------------------
-- API keys (machine-to-machine access, scoped to one tenant)
-- -----------------------------------------------------------------------------
CREATE TABLE api_keys (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name          text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 100),
    prefix        text        NOT NULL,
    key_hash      text        NOT NULL UNIQUE,
    created_by    uuid        REFERENCES users (id) ON DELETE SET NULL,
    expires_at    timestamptz,
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);
CREATE INDEX api_keys_tenant_created_idx ON api_keys (tenant_id, created_at DESC);

CREATE TABLE api_key_permissions (
    api_key_id     uuid     NOT NULL REFERENCES api_keys (id) ON DELETE CASCADE,
    permission_id  smallint NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
    PRIMARY KEY (api_key_id, permission_id)
);

-- -----------------------------------------------------------------------------
-- Audit log (append-only)
-- No foreign keys on purpose: history must survive deletion of what it describes.
-- -----------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id            bigint      PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    tenant_id     uuid,                       -- NULL = platform-level event
    actor_type    text        NOT NULL CHECK (actor_type IN ('user', 'api_key', 'system', 'anonymous')),
    actor_id      uuid,
    actor_email   text        NOT NULL DEFAULT '',
    action        text        NOT NULL,
    target_type   text        NOT NULL DEFAULT '',
    target_id     text        NOT NULL DEFAULT '',
    metadata      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ip_address    text        NOT NULL DEFAULT '',
    user_agent    text        NOT NULL DEFAULT '',
    request_id    text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_tenant_id_idx        ON audit_logs (tenant_id, id DESC);
CREATE INDEX audit_logs_tenant_action_idx    ON audit_logs (tenant_id, action, id DESC);
CREATE INDEX audit_logs_tenant_actor_idx     ON audit_logs (tenant_id, actor_id, id DESC);
CREATE INDEX audit_logs_tenant_target_idx    ON audit_logs (tenant_id, target_type, target_id, id DESC);
CREATE INDEX audit_logs_tenant_created_idx   ON audit_logs (tenant_id, created_at DESC);

-- Enforce append-only semantics at the database level.
CREATE OR REPLACE FUNCTION audit_logs_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
