package role

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the role module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	ListPermissions(ctx context.Context) ([]dbgen.Permission, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
	CreateRole(ctx context.Context, arg dbgen.CreateRoleParams) (dbgen.Role, error)
	GetRole(ctx context.Context, arg dbgen.GetRoleParams) (dbgen.Role, error)
	GetRoleForUpdate(ctx context.Context, arg dbgen.GetRoleForUpdateParams) (dbgen.Role, error)
	ListRoles(ctx context.Context, arg dbgen.ListRolesParams) ([]dbgen.ListRolesRow, error)
	CountRoles(ctx context.Context, arg dbgen.CountRolesParams) (int64, error)
	CountRoleUsers(ctx context.Context, arg dbgen.CountRoleUsersParams) (int32, error)
	UpdateRole(ctx context.Context, arg dbgen.UpdateRoleParams) (dbgen.Role, error)
	BumpRoleVersion(ctx context.Context, arg dbgen.BumpRoleVersionParams) error
	DeleteRole(ctx context.Context, arg dbgen.DeleteRoleParams) (int64, error)
	CountRolesInTenant(ctx context.Context, arg dbgen.CountRolesInTenantParams) (int32, error)
	ListRolePermissionCodes(ctx context.Context, roleID uuid.UUID) ([]string, error)
	ListTenantRolePermissions(ctx context.Context, tenantID uuid.UUID) ([]dbgen.ListTenantRolePermissionsRow, error)
	ListPermissionCodesForRoles(ctx context.Context, arg dbgen.ListPermissionCodesForRolesParams) ([]string, error)
	DeleteRolePermissions(ctx context.Context, roleID uuid.UUID) error
	AddRolePermissions(ctx context.Context, arg dbgen.AddRolePermissionsParams) error
	ListUserRoles(ctx context.Context, arg dbgen.ListUserRolesParams) ([]dbgen.Role, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	RemoveUserRole(ctx context.Context, arg dbgen.RemoveUserRoleParams) (int64, error)
	CountActiveOwners(ctx context.Context, arg dbgen.CountActiveOwnersParams) (int32, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
