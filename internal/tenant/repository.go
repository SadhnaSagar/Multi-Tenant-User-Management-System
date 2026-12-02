package tenant

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the tenant module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	CreateTenant(ctx context.Context, arg dbgen.CreateTenantParams) (dbgen.Tenant, error)
	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetTenantByIDForUpdate(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	ListTenants(ctx context.Context, arg dbgen.ListTenantsParams) ([]dbgen.Tenant, error)
	CountTenants(ctx context.Context, arg dbgen.CountTenantsParams) (int64, error)
	UpdateTenantName(ctx context.Context, arg dbgen.UpdateTenantNameParams) (dbgen.Tenant, error)
	UpdateTenantStatus(ctx context.Context, arg dbgen.UpdateTenantStatusParams) (dbgen.Tenant, error)
	RevokeTenantSessions(ctx context.Context, arg dbgen.RevokeTenantSessionsParams) ([]uuid.UUID, error)

	CreateRole(ctx context.Context, arg dbgen.CreateRoleParams) (dbgen.Role, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	CreateUser(ctx context.Context, arg dbgen.CreateUserParams) (dbgen.User, error)
	UpsertMembership(ctx context.Context, arg dbgen.UpsertMembershipParams) (dbgen.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
