-- name: CreateInvitation :one
INSERT INTO invitations (tenant_id, email, full_name, token_hash, invited_by, expires_at)
VALUES (@tenant_id, @email, @full_name, @token_hash, @invited_by, @expires_at)
RETURNING *;

-- name: AddInvitationRoles :exec
INSERT INTO invitation_roles (tenant_id, invitation_id, role_id)
SELECT @tenant_id, @invitation_id, unnest(@role_ids::uuid[])
ON CONFLICT DO NOTHING;

-- name: ListInvitationRoles :many
SELECT r.id, r.name FROM invitation_roles ir
JOIN roles r ON r.id = ir.role_id
WHERE ir.tenant_id = @tenant_id AND ir.invitation_id = @invitation_id
ORDER BY lower(r.name);

-- name: GetInvitation :one
SELECT * FROM invitations WHERE tenant_id = @tenant_id AND id = @id;

-- name: GetInvitationByTokenHash :one
SELECT i.*, t.name AS tenant_name, t.code AS tenant_code, t.status AS tenant_status
FROM invitations i
JOIN tenants t ON t.id = i.tenant_id
WHERE i.token_hash = @token_hash;

-- name: ListInvitations :many
SELECT * FROM invitations
WHERE tenant_id = @tenant_id
  AND (sqlc.narg('status')::text IS NULL
       OR (sqlc.narg('status')::text = 'pending'  AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now())
       OR (sqlc.narg('status')::text = 'accepted' AND accepted_at IS NOT NULL)
       OR (sqlc.narg('status')::text = 'revoked'  AND revoked_at IS NOT NULL)
       OR (sqlc.narg('status')::text = 'expired'  AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()))
  AND (sqlc.narg('search')::text IS NULL OR email::text ILIKE '%' || sqlc.narg('search')::text || '%')
ORDER BY created_at DESC, id
LIMIT @lim OFFSET @off;

-- name: CountInvitations :one
SELECT count(*) FROM invitations
WHERE tenant_id = @tenant_id
  AND (sqlc.narg('status')::text IS NULL
       OR (sqlc.narg('status')::text = 'pending'  AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now())
       OR (sqlc.narg('status')::text = 'accepted' AND accepted_at IS NOT NULL)
       OR (sqlc.narg('status')::text = 'revoked'  AND revoked_at IS NOT NULL)
       OR (sqlc.narg('status')::text = 'expired'  AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()))
  AND (sqlc.narg('search')::text IS NULL OR email::text ILIKE '%' || sqlc.narg('search')::text || '%');

-- name: RevokeInvitation :execrows
UPDATE invitations SET revoked_at = now()
WHERE tenant_id = @tenant_id AND id = @id AND accepted_at IS NULL AND revoked_at IS NULL;

-- name: RevokeOpenInvitationsForEmail :exec
-- Expired-but-open invitations still hold the unique (tenant, email) slot.
UPDATE invitations SET revoked_at = now()
WHERE tenant_id = @tenant_id AND email = @email AND accepted_at IS NULL AND revoked_at IS NULL
  AND expires_at <= now();

-- name: RenewInvitationToken :one
UPDATE invitations SET token_hash = @token_hash, expires_at = @expires_at
WHERE tenant_id = @tenant_id AND id = @id AND accepted_at IS NULL AND revoked_at IS NULL
RETURNING *;

-- name: AcceptInvitation :execrows
UPDATE invitations SET accepted_at = now()
WHERE id = @id AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now();
