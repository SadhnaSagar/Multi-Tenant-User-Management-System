-- name: CreateAPIKey :one
INSERT INTO api_keys (tenant_id, name, prefix, key_hash, created_by, expires_at)
VALUES (@tenant_id, @name, @prefix, @key_hash, @created_by, @expires_at)
RETURNING *;

-- name: AddAPIKeyPermissions :exec
INSERT INTO api_key_permissions (api_key_id, permission_id)
SELECT @api_key_id, p.id FROM permissions p WHERE p.code = ANY(@codes::text[])
ON CONFLICT DO NOTHING;

-- name: ListAPIKeyPermissionCodes :many
SELECT p.code FROM api_key_permissions akp
JOIN permissions p ON p.id = akp.permission_id
WHERE akp.api_key_id = @api_key_id
ORDER BY p.code;

-- name: ListAPIKeys :many
SELECT * FROM api_keys
WHERE tenant_id = @tenant_id
ORDER BY created_at DESC, id
LIMIT @lim OFFSET @off;

-- name: CountAPIKeys :one
SELECT count(*) FROM api_keys WHERE tenant_id = @tenant_id;

-- name: GetAPIKey :one
SELECT * FROM api_keys WHERE tenant_id = @tenant_id AND id = @id;

-- name: GetAPIKeyByHash :one
SELECT k.*, t.status AS tenant_status
FROM api_keys k
JOIN tenants t ON t.id = k.tenant_id
WHERE k.key_hash = @key_hash;

-- name: RevokeAPIKey :execrows
UPDATE api_keys SET revoked_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND revoked_at IS NULL;

-- name: TouchAPIKey :exec
-- Throttled to one write per minute per key to avoid write amplification.
UPDATE api_keys SET last_used_at = now()
WHERE id = @id AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute');
