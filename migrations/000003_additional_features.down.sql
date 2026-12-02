UPDATE permissions SET description = CASE code
    WHEN 'tenant:read'   THEN 'View organization profile'
    WHEN 'tenant:update' THEN 'Change organization name'
    WHEN 'user:read'     THEN 'View users'
    WHEN 'role:create'   THEN 'Create roles'
    WHEN 'audit:read'    THEN 'View audit logs'
    ELSE description END
WHERE code IN ('tenant:read', 'tenant:update', 'user:read', 'role:create', 'audit:read');

DROP TABLE IF EXISTS api_key_permissions;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS invitation_roles;
DROP TABLE IF EXISTS invitations;
DROP TABLE IF EXISTS password_reset_tokens;
DROP TABLE IF EXISTS user_backup_codes;

-- role_permissions rows for these codes are removed by ON DELETE CASCADE.
DELETE FROM permissions WHERE resource IN ('invitation', 'session', 'apikey');

-- Audit rows written by API keys are kept; they become 'system' events. The
-- table is append-only, so the trigger is paused for this one change.
ALTER TABLE audit_logs DISABLE TRIGGER USER;
UPDATE audit_logs SET actor_type = 'system' WHERE actor_type = 'api_key';
ALTER TABLE audit_logs ENABLE TRIGGER USER;
ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_actor_type_check;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_actor_type_check
    CHECK (actor_type IN ('user', 'system', 'anonymous'));

ALTER TABLE sessions           DROP COLUMN mfa_verified;
ALTER TABLE roles              DROP COLUMN version;
ALTER TABLE tenant_memberships DROP COLUMN version;
ALTER TABLE users
    DROP COLUMN mfa_enabled, DROP COLUMN mfa_secret_enc, DROP COLUMN failed_login_count,
    DROP COLUMN locked_until, DROP COLUMN password_changed_at, DROP COLUMN version;
ALTER TABLE tenants
    DROP COLUMN password_min_length, DROP COLUMN password_require_upper, DROP COLUMN password_require_lower,
    DROP COLUMN password_require_number, DROP COLUMN password_require_symbol, DROP COLUMN require_mfa,
    DROP COLUMN version;
