package invitation

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the invitation module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	CreateInvitation(ctx context.Context, arg dbgen.CreateInvitationParams) (dbgen.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg dbgen.AddInvitationRolesParams) error
	ListInvitationRoles(ctx context.Context, arg dbgen.ListInvitationRolesParams) ([]dbgen.ListInvitationRolesRow, error)
	GetInvitation(ctx context.Context, arg dbgen.GetInvitationParams) (dbgen.Invitation, error)
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (dbgen.GetInvitationByTokenHashRow, error)
	ListInvitations(ctx context.Context, arg dbgen.ListInvitationsParams) ([]dbgen.Invitation, error)
	CountInvitations(ctx context.Context, arg dbgen.CountInvitationsParams) (int64, error)
	RevokeInvitation(ctx context.Context, arg dbgen.RevokeInvitationParams) (int64, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg dbgen.RevokeOpenInvitationsForEmailParams) error
	RenewInvitationToken(ctx context.Context, arg dbgen.RenewInvitationTokenParams) (dbgen.Invitation, error)
	AcceptInvitation(ctx context.Context, id uuid.UUID) (int64, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	CreateUser(ctx context.Context, arg dbgen.CreateUserParams) (dbgen.User, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	UpsertMembership(ctx context.Context, arg dbgen.UpsertMembershipParams) (dbgen.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	GetRoleByName(ctx context.Context, arg dbgen.GetRoleByNameParams) (dbgen.Role, error)
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
