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

-- name: UpdateTenantName :one
UPDATE tenants SET name = @name
WHERE id = @id
RETURNING *;

-- name: UpdateTenantStatus :one
UPDATE tenants SET status = @status
WHERE id = @id
RETURNING *;
