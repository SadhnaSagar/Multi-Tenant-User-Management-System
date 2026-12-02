-- ============================================================================
-- Sessions & refresh tokens
-- ============================================================================

-- name: CreateSession :one
INSERT INTO sessions (user_id, tenant_id, user_agent, ip_address, expires_at)
VALUES (@user_id, @tenant_id, @user_agent, @ip_address, @expires_at)
RETURNING *;

-- name: GetSession :one
SELECT * FROM sessions WHERE id = @id;

-- name: TouchSession :exec
UPDATE sessions SET last_used_at = now(), expires_at = @expires_at WHERE id = @id;

-- name: RevokeSession :execrows
UPDATE sessions SET revoked_at = now(), revoked_reason = @reason
WHERE id = @id AND revoked_at IS NULL;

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

-- name: CreateRefreshToken :one
INSERT INTO refresh_tokens (session_id, token_hash, expires_at)
VALUES (@session_id, @token_hash, @expires_at)
RETURNING *;

-- name: GetRefreshTokenByHash :one
SELECT rt.id, rt.session_id, rt.expires_at, rt.used_at,
       s.user_id, s.tenant_id, s.revoked_at AS session_revoked_at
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
