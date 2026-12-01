-- ============================================================================
-- Global user identities
-- ============================================================================

-- name: CreateUser :one
INSERT INTO users (email, full_name, password_hash, is_platform_admin)
VALUES (@email, @full_name, @password_hash, @is_platform_admin)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = @id AND deleted_at IS NULL;

-- name: GetUserByIDForUpdate :one
SELECT * FROM users WHERE id = @id AND deleted_at IS NULL FOR UPDATE;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = @email AND deleted_at IS NULL;

-- name: UpdateUserProfile :one
UPDATE users SET full_name = @full_name, version = version + 1
WHERE id = @id AND deleted_at IS NULL
RETURNING *;

-- name: UpdateUserByPlatform :one
UPDATE users SET
    email     = @email,
    full_name = @full_name,
    status    = @status,
    version   = version + 1
WHERE id = @id AND deleted_at IS NULL
RETURNING *;

-- name: UpdateUserPassword :exec
UPDATE users SET
    password_hash       = @password_hash,
    password_changed_at = now(),
    failed_login_count  = 0,
    locked_until        = NULL,
    version             = version + 1
WHERE id = @id;

-- name: RecordLoginFailure :one
-- Increments the failure counter; when it reaches max_attempts the account
-- is locked for lock_seconds and the counter starts again.
UPDATE users SET
    failed_login_count = CASE WHEN failed_login_count + 1 >= @max_attempts::int THEN 0
                              ELSE failed_login_count + 1 END,
    locked_until       = CASE WHEN failed_login_count + 1 >= @max_attempts::int
                              THEN now() + make_interval(secs => @lock_seconds::int)
                              ELSE locked_until END
WHERE id = @id
RETURNING failed_login_count, locked_until;

-- name: RecordLoginSuccess :exec
UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = now()
WHERE id = @id;

-- name: UnlockUser :exec
UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = @id;

-- name: SetUserMFASecret :exec
UPDATE users SET mfa_secret_enc = @mfa_secret_enc WHERE id = @id;

-- name: EnableUserMFA :exec
UPDATE users SET mfa_enabled = true, version = version + 1 WHERE id = @id;

-- name: DisableUserMFA :exec
UPDATE users SET mfa_enabled = false, mfa_secret_enc = NULL, version = version + 1 WHERE id = @id;

-- name: SoftDeleteUser :exec
UPDATE users SET deleted_at = now(), status = 'disabled', version = version + 1
WHERE id = @id AND deleted_at IS NULL;

-- name: ListPlatformUsers :many
SELECT * FROM users
WHERE deleted_at IS NULL
  AND (sqlc.narg('search')::text IS NULL
       OR email::text ILIKE '%' || sqlc.narg('search')::text || '%'
       OR full_name ILIKE '%' || sqlc.narg('search')::text || '%')
ORDER BY created_at DESC, id
LIMIT @lim OFFSET @off;

-- name: CountPlatformUsers :one
SELECT count(*) FROM users
WHERE deleted_at IS NULL
  AND (sqlc.narg('search')::text IS NULL
       OR email::text ILIKE '%' || sqlc.narg('search')::text || '%'
       OR full_name ILIKE '%' || sqlc.narg('search')::text || '%');

-- name: GetStrictestPasswordPolicy :one
-- A user's password is shared by every tenant they belong to, so the
-- strictest policy among those tenants applies.
SELECT
    COALESCE(max(t.password_min_length), 8)::int        AS min_length,
    COALESCE(bool_or(t.password_require_upper), false)::bool  AS require_upper,
    COALESCE(bool_or(t.password_require_lower), false)::bool  AS require_lower,
    COALESCE(bool_or(t.password_require_number), false)::bool AS require_number,
    COALESCE(bool_or(t.password_require_symbol), false)::bool AS require_symbol,
    COALESCE(bool_or(t.require_mfa), false)::bool             AS require_mfa
FROM tenant_memberships m
JOIN tenants t ON t.id = m.tenant_id
WHERE m.user_id = @user_id AND m.deleted_at IS NULL;

-- ============================================================================
-- Backup codes (MFA recovery)
-- ============================================================================

-- name: InsertBackupCode :exec
INSERT INTO user_backup_codes (user_id, code_hash) VALUES (@user_id, @code_hash);

-- name: ListUnusedBackupCodes :many
SELECT * FROM user_backup_codes WHERE user_id = @user_id AND used_at IS NULL;

-- name: UseBackupCode :execrows
UPDATE user_backup_codes SET used_at = now() WHERE id = @id AND used_at IS NULL;

-- name: DeleteUserBackupCodes :exec
DELETE FROM user_backup_codes WHERE user_id = @user_id;

-- ============================================================================
-- Tenant memberships (the "user" resource as a tenant sees it)
-- ============================================================================

-- name: UpsertMembership :one
-- Creates a membership or restores a previously soft-deleted one.
INSERT INTO tenant_memberships (tenant_id, user_id, created_by)
VALUES (@tenant_id, @user_id, @created_by)
ON CONFLICT (tenant_id, user_id) DO UPDATE SET
    deleted_at = NULL,
    status     = 'active',
    created_by = EXCLUDED.created_by,
    version    = tenant_memberships.version + 1
RETURNING *;

-- name: GetMembership :one
SELECT * FROM tenant_memberships
WHERE tenant_id = @tenant_id AND user_id = @user_id AND deleted_at IS NULL;

-- name: GetMembershipForUpdate :one
SELECT * FROM tenant_memberships
WHERE tenant_id = @tenant_id AND user_id = @user_id AND deleted_at IS NULL
FOR UPDATE;

-- name: UpdateMembershipStatus :one
UPDATE tenant_memberships SET status = @status, version = version + 1
WHERE tenant_id = @tenant_id AND user_id = @user_id AND deleted_at IS NULL
RETURNING *;

-- name: SoftDeleteMembership :execrows
UPDATE tenant_memberships SET deleted_at = now(), status = 'disabled', version = version + 1
WHERE tenant_id = @tenant_id AND user_id = @user_id AND deleted_at IS NULL;

-- name: GetTenantUser :one
SELECT u.id, u.email, u.full_name, u.mfa_enabled, u.last_login_at, u.locked_until,
       u.version AS user_version, m.status, m.version AS membership_version,
       m.created_at AS joined_at, m.updated_at
FROM tenant_memberships m
JOIN users u ON u.id = m.user_id
WHERE m.tenant_id = @tenant_id AND m.user_id = @user_id
  AND m.deleted_at IS NULL AND u.deleted_at IS NULL;

-- name: ListTenantUsers :many
SELECT u.id, u.email, u.full_name, u.mfa_enabled, u.last_login_at, u.locked_until,
       u.version AS user_version, m.status, m.version AS membership_version,
       m.created_at AS joined_at, m.updated_at
FROM tenant_memberships m
JOIN users u ON u.id = m.user_id
WHERE m.tenant_id = @tenant_id
  AND m.deleted_at IS NULL AND u.deleted_at IS NULL
  AND (sqlc.narg('status')::text IS NULL OR m.status = sqlc.narg('status')::text)
  AND (sqlc.narg('search')::text IS NULL
       OR u.email::text ILIKE '%' || sqlc.narg('search')::text || '%'
       OR u.full_name ILIKE '%' || sqlc.narg('search')::text || '%')
  AND (sqlc.narg('role_id')::uuid IS NULL OR EXISTS (
        SELECT 1 FROM user_roles ur
        WHERE ur.tenant_id = m.tenant_id AND ur.user_id = m.user_id
          AND ur.role_id = sqlc.narg('role_id')::uuid))
ORDER BY
    CASE WHEN @sort::text = 'email'       THEN u.email::text END ASC,
    CASE WHEN @sort::text = '-email'      THEN u.email::text END DESC,
    CASE WHEN @sort::text = 'name'        THEN u.full_name END ASC,
    CASE WHEN @sort::text = '-name'       THEN u.full_name END DESC,
    CASE WHEN @sort::text = 'created_at'  THEN m.created_at END ASC,
    m.created_at DESC,
    u.id
LIMIT @lim OFFSET @off;

-- name: CountTenantUsers :one
SELECT count(*)
FROM tenant_memberships m
JOIN users u ON u.id = m.user_id
WHERE m.tenant_id = @tenant_id
  AND m.deleted_at IS NULL AND u.deleted_at IS NULL
  AND (sqlc.narg('status')::text IS NULL OR m.status = sqlc.narg('status')::text)
  AND (sqlc.narg('search')::text IS NULL
       OR u.email::text ILIKE '%' || sqlc.narg('search')::text || '%'
       OR u.full_name ILIKE '%' || sqlc.narg('search')::text || '%')
  AND (sqlc.narg('role_id')::uuid IS NULL OR EXISTS (
        SELECT 1 FROM user_roles ur
        WHERE ur.tenant_id = m.tenant_id AND ur.user_id = m.user_id
          AND ur.role_id = sqlc.narg('role_id')::uuid));

-- name: ListUserTenants :many
SELECT t.id, t.name, t.code, t.status AS tenant_status, m.status AS membership_status, m.created_at AS joined_at
FROM tenant_memberships m
JOIN tenants t ON t.id = m.tenant_id
WHERE m.user_id = @user_id AND m.deleted_at IS NULL
ORDER BY t.name;

-- name: GetPrincipalState :one
-- Everything the auth middleware needs to decide if a tenant token is still valid.
SELECT t.status AS tenant_status,
       m.status AS membership_status,
       (m.deleted_at IS NOT NULL)::bool AS membership_deleted,
       u.status AS user_status,
       (u.deleted_at IS NOT NULL)::bool AS user_deleted
FROM users u
JOIN tenant_memberships m ON m.user_id = u.id
JOIN tenants t ON t.id = m.tenant_id
WHERE u.id = @user_id AND m.tenant_id = @tenant_id;
