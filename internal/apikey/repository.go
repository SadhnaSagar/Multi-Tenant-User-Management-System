package apikey

import (
	"context"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the apikey module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	audit.Writer
	CreateAPIKey(ctx context.Context, arg dbgen.CreateAPIKeyParams) (dbgen.ApiKey, error)
	AddAPIKeyPermissions(ctx context.Context, arg dbgen.AddAPIKeyPermissionsParams) error
	ListAPIKeyPermissionCodes(ctx context.Context, apiKeyID uuid.UUID) ([]string, error)
	ListAPIKeys(ctx context.Context, arg dbgen.ListAPIKeysParams) ([]dbgen.ApiKey, error)
	CountAPIKeys(ctx context.Context, tenantID uuid.UUID) (int64, error)
	GetAPIKey(ctx context.Context, arg dbgen.GetAPIKeyParams) (dbgen.ApiKey, error)
	RevokeAPIKey(ctx context.Context, arg dbgen.RevokeAPIKeyParams) (int64, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
