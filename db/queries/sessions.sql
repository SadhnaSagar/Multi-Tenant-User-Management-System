-- ============================================================================
-- Sessions & refresh tokens
-- ============================================================================

-- name: CreateSession :one
INSERT INTO sessions (user_id, tenant_id, user_agent, ip_address, mfa_verified, expires_at)
VALUES (@user_id, @tenant_id, @user_agent, @ip_address, @mfa_verified, @expires_at)
RETURNING *;

-- name: GetSession :one
SELECT * FROM sessions WHERE id = @id;

-- name: TouchSession :exec
UPDATE sessions SET last_used_at = now(), expires_at = @expires_at WHERE id = @id;

-- name: RevokeSession :execrows
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE id = @id AND revoked_at IS NULL;

-- name: RevokeUserSession :execrows
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE id = @id AND user_id = @user_id AND revoked_at IS NULL;

-- name: RevokeUserSessions :many
-- Revoke every session of a user, optionally keeping one (the current one).
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE user_id = @user_id AND revoked_at IS NULL AND id <> @keep_session_id
RETURNING id;

-- name: RevokeTenantUserSessions :many
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE tenant_id = @tenant_id AND user_id = @user_id AND revoked_at IS NULL
RETURNING id;

-- name: RevokeTenantSessions :many
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE tenant_id = @tenant_id AND revoked_at IS NULL
RETURNING id;

-- name: ListUserSessions :many
SELECT s.*, t.name AS tenant_name, t.code AS tenant_code
FROM sessions s
LEFT JOIN tenants t ON t.id = s.tenant_id
WHERE s.user_id = @user_id AND s.revoked_at IS NULL AND s.expires_at > now()
ORDER BY s.last_used_at DESC;

-- name: ListTenantUserSessions :many
SELECT * FROM sessions
WHERE tenant_id = @tenant_id AND user_id = @user_id AND revoked_at IS NULL AND expires_at > now()
ORDER BY last_used_at DESC;

-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (session_id, token_hash, expires_at)
VALUES (@session_id, @token_hash, @expires_at)
RETURNING *;

-- name: GetRefreshTokenByHash :one
SELECT rt.id, rt.session_id, rt.expires_at, rt.used_at,
       s.user_id, s.tenant_id, s.revoked_at AS session_revoked_at, s.mfa_verified
FROM refresh_tokens rt
JOIN sessions s ON s.id = rt.session_id
WHERE rt.token_hash = @token_hash;

-- name: MarkRefreshTokenUsed :execrows
-- Atomic rotation guard: only one concurrent refresh can win.
UPDATE refresh_tokens SET used_at = now() WHERE id = @id AND used_at IS NULL;

-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM refresh_tokens WHERE expires_at < now() - interval '1 day';

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at < now() - interval '30 days';

-- ============================================================================
-- Password reset tokens
-- ============================================================================

-- name: CreatePasswordResetToken :exec
INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
VALUES (@user_id, @token_hash, @expires_at);

-- name: GetPasswordResetToken :one
SELECT * FROM password_reset_tokens WHERE token_hash = @token_hash;

-- name: UsePasswordResetToken :execrows
UPDATE password_reset_tokens SET used_at = now()
WHERE id = @id AND used_at IS NULL AND expires_at > now();

-- name: InvalidateUserResetTokens :exec
UPDATE password_reset_tokens SET used_at = now()
WHERE user_id = @user_id AND used_at IS NULL;
