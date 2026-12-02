-- ============================================================================
-- Permission catalogue
-- ============================================================================

-- name: ListPermissions :many
SELECT * FROM permissions ORDER BY resource, action;

-- name: CountPermissionsByCodes :one
SELECT count(*)::int FROM permissions WHERE code = ANY(@codes::text[]);

-- ============================================================================
-- Roles (tenant-scoped)
-- ============================================================================

-- name: CreateRole :one
INSERT INTO roles (tenant_id, name, description, is_owner)
VALUES (@tenant_id, @name, @description, @is_owner)
RETURNING *;

-- name: GetRole :one
SELECT * FROM roles WHERE tenant_id = @tenant_id AND id = @id;

-- name: GetRoleForUpdate :one
SELECT * FROM roles WHERE tenant_id = @tenant_id AND id = @id FOR UPDATE;

-- name: GetOwnerRole :one
SELECT * FROM roles WHERE tenant_id = @tenant_id AND is_owner;

-- name: GetRoleByName :one
SELECT * FROM roles WHERE tenant_id = @tenant_id AND lower(name) = lower(@name::text);

-- name: ListRoles :many
SELECT r.id, r.tenant_id, r.name, r.description, r.is_owner, r.version, r.created_at, r.updated_at,
       (SELECT count(*) FROM user_roles ur
         JOIN tenant_memberships m ON m.tenant_id = ur.tenant_id AND m.user_id = ur.user_id
         WHERE ur.tenant_id = r.tenant_id AND ur.role_id = r.id AND m.deleted_at IS NULL)::int AS user_count
FROM roles r
WHERE r.tenant_id = @tenant_id
  AND (sqlc.narg('search')::text IS NULL OR r.name ILIKE '%' || sqlc.narg('search')::text || '%')
ORDER BY r.is_owner DESC, lower(r.name), r.id
LIMIT @lim OFFSET @off;

-- name: CountRoles :one
SELECT count(*) FROM roles
WHERE tenant_id = @tenant_id
  AND (sqlc.narg('search')::text IS NULL OR name ILIKE '%' || sqlc.narg('search')::text || '%');

-- name: CountRoleUsers :one
SELECT count(*)::int FROM user_roles ur
JOIN tenant_memberships m ON m.tenant_id = ur.tenant_id AND m.user_id = ur.user_id
WHERE ur.tenant_id = @tenant_id AND ur.role_id = @role_id AND m.deleted_at IS NULL;

-- name: UpdateRole :one
UPDATE roles SET name = @name, description = @description, version = version + 1
WHERE tenant_id = @tenant_id AND id = @id
RETURNING *;

-- name: BumpRoleVersion :exec
UPDATE roles SET version = version + 1 WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteRole :execrows
DELETE FROM roles WHERE tenant_id = @tenant_id AND id = @id AND NOT is_owner;

-- name: CountRolesInTenant :one
SELECT count(*)::int FROM roles WHERE tenant_id = @tenant_id AND id = ANY(@ids::uuid[]);

-- ============================================================================
-- Role permissions
-- ============================================================================

-- name: ListRolePermissionCodes :many
SELECT p.code FROM role_permissions rp
JOIN permissions p ON p.id = rp.permission_id
WHERE rp.role_id = @role_id
ORDER BY p.code;

-- name: ListTenantRolePermissions :many
-- Used to build the role x permission matrix in a single query.
SELECT rp.role_id, p.code
FROM role_permissions rp
JOIN roles r ON r.id = rp.role_id
JOIN permissions p ON p.id = rp.permission_id
WHERE r.tenant_id = @tenant_id;

-- name: ListPermissionCodesForRoles :many
-- Effective permissions of a set of roles (owner roles get the full catalogue).
SELECT DISTINCT p.code FROM role_permissions rp
JOIN permissions p ON p.id = rp.permission_id
JOIN roles r ON r.id = rp.role_id
WHERE r.tenant_id = @tenant_id AND rp.role_id = ANY(@role_ids::uuid[])
UNION
SELECT p.code FROM permissions p
WHERE EXISTS (SELECT 1 FROM roles r
              WHERE r.tenant_id = @tenant_id AND r.id = ANY(@role_ids::uuid[]) AND r.is_owner);

-- name: DeleteRolePermissions :exec
DELETE FROM role_permissions WHERE role_id = @role_id;

-- name: AddRolePermissions :exec
INSERT INTO role_permissions (role_id, permission_id)
SELECT @role_id, p.id FROM permissions p WHERE p.code = ANY(@codes::text[])
ON CONFLICT DO NOTHING;

-- ============================================================================
-- User <-> role assignments
-- ============================================================================

-- name: ListUserRoles :many
SELECT r.* FROM user_roles ur
JOIN roles r ON r.id = ur.role_id
WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id
ORDER BY r.is_owner DESC, lower(r.name);

-- name: ListRolesForUsers :many
SELECT ur.user_id, r.id, r.name, r.is_owner
FROM user_roles ur
JOIN roles r ON r.id = ur.role_id
WHERE ur.tenant_id = @tenant_id AND ur.user_id = ANY(@user_ids::uuid[])
ORDER BY lower(r.name);

-- name: AddUserRoles :exec
INSERT INTO user_roles (tenant_id, user_id, role_id, assigned_by)
SELECT @tenant_id, @user_id, unnest(@role_ids::uuid[]), @assigned_by
ON CONFLICT DO NOTHING;

-- name: RemoveUserRole :execrows
DELETE FROM user_roles WHERE tenant_id = @tenant_id AND user_id = @user_id AND role_id = @role_id;

-- name: DeleteUserRoles :exec
DELETE FROM user_roles WHERE tenant_id = @tenant_id AND user_id = @user_id;

-- name: GetUserPermissionCodes :many
-- Effective permissions of a user in a tenant. Holders of the owner role get
-- the full catalogue, including permissions added in future migrations.
SELECT DISTINCT p.code
FROM user_roles ur
JOIN role_permissions rp ON rp.role_id = ur.role_id
JOIN permissions p ON p.id = rp.permission_id
WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id
UNION
SELECT p.code FROM permissions p
WHERE EXISTS (
    SELECT 1 FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id AND r.is_owner);

-- name: CountActiveOwners :one
-- Active owners of a tenant, optionally ignoring one user (the one about to
-- lose ownership) so the service can enforce "at least one owner".
SELECT count(DISTINCT ur.user_id)::int
FROM user_roles ur
JOIN roles r ON r.id = ur.role_id AND r.is_owner
JOIN tenant_memberships m ON m.tenant_id = ur.tenant_id AND m.user_id = ur.user_id
JOIN users u ON u.id = ur.user_id
WHERE ur.tenant_id = @tenant_id
  AND m.deleted_at IS NULL AND m.status = 'active'
  AND u.deleted_at IS NULL AND u.status = 'active'
  AND ur.user_id <> @excluded_user_id;

-- name: IsOwner :one
SELECT EXISTS (
    SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
    WHERE ur.tenant_id = @tenant_id AND ur.user_id = @user_id AND r.is_owner
)::bool;
