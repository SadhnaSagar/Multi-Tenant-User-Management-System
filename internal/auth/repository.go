package auth

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the auth module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	GetUserByID(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	GetUserByEmail(ctx context.Context, email string) (dbgen.User, error)
	GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (dbgen.User, error)
	UpdateUserProfile(ctx context.Context, arg dbgen.UpdateUserProfileParams) (dbgen.User, error)
	UpdateUserPassword(ctx context.Context, arg dbgen.UpdateUserPasswordParams) error
	RecordLoginFailure(ctx context.Context, arg dbgen.RecordLoginFailureParams) (dbgen.RecordLoginFailureRow, error)
	RecordLoginSuccess(ctx context.Context, id uuid.UUID) error
	SetUserMFASecret(ctx context.Context, arg dbgen.SetUserMFASecretParams) error
	EnableUserMFA(ctx context.Context, id uuid.UUID) error
	DisableUserMFA(ctx context.Context, id uuid.UUID) error
	InsertBackupCode(ctx context.Context, arg dbgen.InsertBackupCodeParams) error
	ListUnusedBackupCodes(ctx context.Context, userID uuid.UUID) ([]dbgen.UserBackupCode, error)
	UseBackupCode(ctx context.Context, id uuid.UUID) (int64, error)
	DeleteUserBackupCodes(ctx context.Context, userID uuid.UUID) error
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (dbgen.GetStrictestPasswordPolicyRow, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (dbgen.Tenant, error)
	GetTenantByCode(ctx context.Context, code string) (dbgen.Tenant, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]dbgen.ListUserTenantsRow, error)
	ListUserRoles(ctx context.Context, arg dbgen.ListUserRolesParams) ([]dbgen.Role, error)

	CreateSession(ctx context.Context, arg dbgen.CreateSessionParams) (dbgen.Session, error)
	GetSession(ctx context.Context, id uuid.UUID) (dbgen.Session, error)
	TouchSession(ctx context.Context, arg dbgen.TouchSessionParams) error
	RevokeSession(ctx context.Context, arg dbgen.RevokeSessionParams) (int64, error)
	RevokeUserSession(ctx context.Context, arg dbgen.RevokeUserSessionParams) (int64, error)
	RevokeUserSessions(ctx context.Context, arg dbgen.RevokeUserSessionsParams) ([]uuid.UUID, error)
	RevokeTenantUserSessions(ctx context.Context, arg dbgen.RevokeTenantUserSessionsParams) ([]uuid.UUID, error)
	ListUserSessions(ctx context.Context, userID uuid.UUID) ([]dbgen.ListUserSessionsRow, error)
	ListTenantUserSessions(ctx context.Context, arg dbgen.ListTenantUserSessionsParams) ([]dbgen.Session, error)
	CreateRefreshToken(ctx context.Context, arg dbgen.CreateRefreshTokenParams) (dbgen.RefreshToken, error)
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (dbgen.GetRefreshTokenByHashRow, error)
	MarkRefreshTokenUsed(ctx context.Context, id uuid.UUID) (int64, error)

	CreatePasswordResetToken(ctx context.Context, arg dbgen.CreatePasswordResetTokenParams) error
	GetPasswordResetToken(ctx context.Context, tokenHash string) (dbgen.PasswordResetToken, error)
	UsePasswordResetToken(ctx context.Context, id uuid.UUID) (int64, error)
	InvalidateUserResetTokens(ctx context.Context, userID uuid.UUID) error
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
