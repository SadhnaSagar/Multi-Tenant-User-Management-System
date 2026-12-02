package user

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the user module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	GetUserByID(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	CreateUser(ctx context.Context, arg dbgen.CreateUserParams) (dbgen.User, error)
	UpdateUserProfile(ctx context.Context, arg dbgen.UpdateUserProfileParams) (dbgen.User, error)
	UpdateUserByPlatform(ctx context.Context, arg dbgen.UpdateUserByPlatformParams) (dbgen.User, error)
	UpdateUserPassword(ctx context.Context, arg dbgen.UpdateUserPasswordParams) error
	UnlockUser(ctx context.Context, id uuid.UUID) error
	SoftDeleteUser(ctx context.Context, id uuid.UUID) error
	ListPlatformUsers(ctx context.Context, arg dbgen.ListPlatformUsersParams) ([]dbgen.User, error)
	CountPlatformUsers(ctx context.Context, search *string) (int64, error)
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (dbgen.GetStrictestPasswordPolicyRow, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	UpsertMembership(ctx context.Context, arg dbgen.UpsertMembershipParams) (dbgen.TenantMembership, error)
	GetMembershipForUpdate(ctx context.Context, arg dbgen.GetMembershipForUpdateParams) (dbgen.TenantMembership, error)
	UpdateMembershipStatus(ctx context.Context, arg dbgen.UpdateMembershipStatusParams) (dbgen.TenantMembership, error)
	SoftDeleteMembership(ctx context.Context, arg dbgen.SoftDeleteMembershipParams) (int64, error)
	GetTenantUser(ctx context.Context, arg dbgen.GetTenantUserParams) (dbgen.GetTenantUserRow, error)
	ListTenantUsers(ctx context.Context, arg dbgen.ListTenantUsersParams) ([]dbgen.ListTenantUsersRow, error)
	CountTenantUsers(ctx context.Context, arg dbgen.CountTenantUsersParams) (int64, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]dbgen.ListUserTenantsRow, error)

	ListRolesForUsers(ctx context.Context, arg dbgen.ListRolesForUsersParams) ([]dbgen.ListRolesForUsersRow, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	DeleteUserRoles(ctx context.Context, arg dbgen.DeleteUserRolesParams) error
	IsOwner(ctx context.Context, arg dbgen.IsOwnerParams) (bool, error)
	CountActiveOwners(ctx context.Context, arg dbgen.CountActiveOwnersParams) (int32, error)

	RevokeTenantUserSessions(ctx context.Context, arg dbgen.RevokeTenantUserSessionsParams) ([]uuid.UUID, error)
	RevokeUserSessions(ctx context.Context, arg dbgen.RevokeUserSessionsParams) ([]uuid.UUID, error)
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
