package audit

import (
	"context"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the persistence layer of the audit module (handler → service →
// repository). The service depends only on this interface; the production
// implementation is the sqlc-generated dbgen.Queries, used both on the
// connection pool and inside transactions (see database.Tx). Unit tests
// substitute in-memory fakes.
type Repository interface {
	ListTenantAuditLogs(ctx context.Context, arg dbgen.ListTenantAuditLogsParams) ([]dbgen.AuditLog, error)
	ListPlatformAuditLogs(ctx context.Context, arg dbgen.ListPlatformAuditLogsParams) ([]dbgen.AuditLog, error)
}

// Compile-time proof that the generated query layer implements the repository.
var _ Repository = (*dbgen.Queries)(nil)
