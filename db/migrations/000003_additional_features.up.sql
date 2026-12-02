-- Additional features (beyond the assignment): per-tenant password policy and
-- MFA enforcement, TOTP 2FA, account lockout, optimistic locking (version
-- columns), password reset, invitations and API keys.

-- Tenants: password policy, MFA enforcement, optimistic locking
ALTER TABLE tenants
    ADD COLUMN password_min_length     int     NOT NULL DEFAULT 8 CHECK (password_min_length BETWEEN 8 AND 128),
    ADD COLUMN password_require_upper  boolean NOT NULL DEFAULT true,
    ADD COLUMN password_require_lower  boolean NOT NULL DEFAULT true,
    ADD COLUMN password_require_number boolean NOT NULL DEFAULT true,
    ADD COLUMN password_require_symbol boolean NOT NULL DEFAULT false,
    ADD COLUMN require_mfa             boolean NOT NULL DEFAULT false,
    ADD COLUMN version                 int     NOT NULL DEFAULT 1;

-- Users: MFA (secret encrypted with AES-256-GCM), lockout, optimistic locking
ALTER TABLE users
    ADD COLUMN mfa_enabled         boolean     NOT NULL DEFAULT false,
    ADD COLUMN mfa_secret_enc      text,
    ADD COLUMN failed_login_count  int         NOT NULL DEFAULT 0,
    ADD COLUMN locked_until        timestamptz,
    ADD COLUMN password_changed_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN version             int         NOT NULL DEFAULT 1;

ALTER TABLE tenant_memberships ADD COLUMN version int NOT NULL DEFAULT 1;
ALTER TABLE roles              ADD COLUMN version int NOT NULL DEFAULT 1;
ALTER TABLE sessions           ADD COLUMN mfa_verified boolean NOT NULL DEFAULT false;

CREATE TABLE user_backup_codes (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   text        NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_backup_codes_user_idx ON user_backup_codes (user_id) WHERE used_at IS NULL;

-- Password reset tokens
CREATE TABLE password_reset_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  text        NOT NULL UNIQUE,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX password_reset_tokens_user_idx ON password_reset_tokens (user_id);

-- Invitations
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

-- API keys (machine-to-machine access, scoped to one tenant)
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

-- Audit entries can now be made by API keys.
ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_actor_type_check;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_actor_type_check
    CHECK (actor_type IN ('user', 'api_key', 'system', 'anonymous'));

-- Extra permissions for the new features.
INSERT INTO permissions (code, resource, action, description) VALUES
    ('invitation:create', 'invitation', 'create', 'Invite users and bulk-import users from CSV'),
    ('invitation:read',   'invitation', 'read',   'View invitations'),
    ('invitation:delete', 'invitation', 'delete', 'Revoke invitations'),
    ('session:read',      'session',    'read',   'View other users'' active sessions'),
    ('session:delete',    'session',    'delete', 'Force-logout other users'),
    ('apikey:create',     'apikey',     'create', 'Create API keys'),
    ('apikey:read',       'apikey',     'read',   'View API keys'),
    ('apikey:delete',     'apikey',     'delete', 'Revoke API keys')
ON CONFLICT (code) DO NOTHING;

UPDATE permissions SET description = CASE code
    WHEN 'tenant:read'   THEN 'View organization profile, settings and statistics'
    WHEN 'tenant:update' THEN 'Change organization name and security settings'
    WHEN 'user:read'     THEN 'View and export users'
    WHEN 'role:create'   THEN 'Create and clone roles'
    WHEN 'audit:read'    THEN 'View and export audit logs'
    ELSE description END
WHERE code IN ('tenant:read', 'tenant:update', 'user:read', 'role:create', 'audit:read');
