-- name: CreateTenant :one
INSERT INTO tenants (name, code)
VALUES (@name, @code)
RETURNING *;

-- name: GetTenantByID :one
SELECT * FROM tenants WHERE id = @id;

-- name: GetTenantByIDForUpdate :one
SELECT * FROM tenants WHERE id = @id FOR UPDATE;

-- name: GetTenantByCode :one
SELECT * FROM tenants WHERE code = @code;

-- name: ListTenants :many
SELECT * FROM tenants
WHERE (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
  AND (sqlc.narg('search')::text IS NULL
       OR name ILIKE '%' || sqlc.narg('search')::text || '%'
       OR code ILIKE '%' || sqlc.narg('search')::text || '%')
ORDER BY created_at DESC, id
LIMIT @lim OFFSET @off;

-- name: CountTenants :one
SELECT count(*) FROM tenants
WHERE (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
  AND (sqlc.narg('search')::text IS NULL
       OR name ILIKE '%' || sqlc.narg('search')::text || '%'
       OR code ILIKE '%' || sqlc.narg('search')::text || '%');

-- name: UpdateTenant :one
UPDATE tenants SET
    name                    = @name,
    password_min_length     = @password_min_length,
    password_require_upper  = @password_require_upper,
    password_require_lower  = @password_require_lower,
    password_require_number = @password_require_number,
    password_require_symbol = @password_require_symbol,
    require_mfa             = @require_mfa,
    version                 = version + 1
WHERE id = @id
RETURNING *;

-- name: UpdateTenantStatus :one
UPDATE tenants SET status = @status, version = version + 1
WHERE id = @id
RETURNING *;

-- name: GetTenantUserStats :one
SELECT
    count(*)::int                                          AS total_users,
    count(*) FILTER (WHERE m.status = 'active')::int       AS active_users,
    count(*) FILTER (WHERE m.status = 'disabled')::int     AS disabled_users,
    count(*) FILTER (WHERE u.mfa_enabled)::int             AS mfa_enabled_users,
    count(*) FILTER (WHERE u.locked_until > now())::int    AS locked_users
FROM tenant_memberships m
JOIN users u ON u.id = m.user_id
WHERE m.tenant_id = @tenant_id AND m.deleted_at IS NULL AND u.deleted_at IS NULL;

-- name: GetTenantObjectCounts :one
SELECT
    (SELECT count(*) FROM roles r WHERE r.tenant_id = @tenant_id)::int AS roles,
    (SELECT count(*) FROM sessions s
      WHERE s.tenant_id = @tenant_id AND s.revoked_at IS NULL AND s.expires_at > now())::int AS active_sessions,
    (SELECT count(*) FROM invitations i
      WHERE i.tenant_id = @tenant_id AND i.accepted_at IS NULL AND i.revoked_at IS NULL
        AND i.expires_at > now())::int AS pending_invitations,
    (SELECT count(*) FROM api_keys k
      WHERE k.tenant_id = @tenant_id AND k.revoked_at IS NULL
        AND (k.expires_at IS NULL OR k.expires_at > now()))::int AS active_api_keys;

-- name: GetTenantDailyLogins :many
SELECT
    date_trunc('day', created_at)::date                                   AS day,
    count(*) FILTER (WHERE action = 'auth.login.succeeded')::int          AS succeeded,
    count(*) FILTER (WHERE action = 'auth.login.failed')::int             AS failed
FROM audit_logs
WHERE tenant_id = @tenant_id
  AND created_at >= now() - make_interval(days => @days::int)
  AND action IN ('auth.login.succeeded', 'auth.login.failed')
GROUP BY 1
ORDER BY 1;
