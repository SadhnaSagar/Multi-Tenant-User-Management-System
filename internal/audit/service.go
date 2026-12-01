package audit

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the audit module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	ListTenantAuditLogs(ctx context.Context, arg dbgen.ListTenantAuditLogsParams) ([]dbgen.AuditLog, error)
	ListPlatformAuditLogs(ctx context.Context, arg dbgen.ListPlatformAuditLogsParams) ([]dbgen.AuditLog, error)
}

type Service struct{ repo Repository }

func NewService(repo Repository) *Service { return &Service{repo: repo} }

// LogDTO is the public representation of an audit entry.
type LogDTO struct {
	ID        string          `json:"id" example:"10342"`
	TenantID  *uuid.UUID      `json:"tenant_id,omitempty"`
	Actor     ActorDTO        `json:"actor"`
	Action    string          `json:"action" example:"user.created"`
	Target    TargetDTO       `json:"target"`
	Metadata  json.RawMessage `json:"metadata" swaggertype:"object"`
	IPAddress string          `json:"ip_address" example:"203.0.113.7"`
	UserAgent string          `json:"user_agent"`
	RequestID string          `json:"request_id"`
	CreatedAt time.Time       `json:"created_at"`
}

type ActorDTO struct {
	Type  string     `json:"type" example:"user"`
	ID    *uuid.UUID `json:"id,omitempty"`
	Email string     `json:"email,omitempty" example:"owner@neosofttech.test"`
}

type TargetDTO struct {
	Type string `json:"type" example:"user"`
	ID   string `json:"id" example:"5b3c..."`
}

func ToDTO(l dbgen.AuditLog) LogDTO {
	return LogDTO{
		ID: strconv.FormatInt(l.ID, 10), TenantID: l.TenantID,
		Actor:  ActorDTO{Type: l.ActorType, ID: l.ActorID, Email: l.ActorEmail},
		Action: l.Action, Target: TargetDTO{Type: l.TargetType, ID: l.TargetID},
		Metadata: l.Metadata, IPAddress: l.IpAddress, UserAgent: l.UserAgent,
		RequestID: l.RequestID, CreatedAt: l.CreatedAt,
	}
}

// Filter holds list filters (all optional).
type Filter struct {
	TenantID   *uuid.UUID // platform view only
	Action     *string
	ActorID    *uuid.UUID
	TargetType *string
	TargetID   *string
	From, To   *time.Time
	Cursor     string
	Limit      int
}

func parseCursor(c string) (*int64, error) {
	if c == "" {
		return nil, nil
	}
	v, err := strconv.ParseInt(c, 10, 64)
	if err != nil || v <= 0 {
		return nil, apperr.Invalid("invalid cursor")
	}
	return &v, nil
}

// ListTenant returns one page of a tenant's audit log, newest first, and the
// cursor for the next page ("" when there are no more entries).
func (s *Service) ListTenant(ctx context.Context, tenantID uuid.UUID, f Filter) ([]LogDTO, string, error) {
	before, err := parseCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.repo.ListTenantAuditLogs(ctx, dbgen.ListTenantAuditLogsParams{
		TenantID: &tenantID, BeforeID: before, Action: f.Action, ActorID: f.ActorID,
		TargetType: f.TargetType, TargetID: f.TargetID, FromTime: f.From, ToTime: f.To,
		Lim: int32(f.Limit + 1),
	})
	if err != nil {
		return nil, "", apperr.Internal(err)
	}
	return page(rows, f.Limit)
}

// ListPlatform returns audit entries across all tenants (super-admin only).
func (s *Service) ListPlatform(ctx context.Context, f Filter) ([]LogDTO, string, error) {
	before, err := parseCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.repo.ListPlatformAuditLogs(ctx, dbgen.ListPlatformAuditLogsParams{
		TenantID: f.TenantID, BeforeID: before, Action: f.Action, ActorID: f.ActorID,
		TargetType: f.TargetType, TargetID: f.TargetID, FromTime: f.From, ToTime: f.To,
		Lim: int32(f.Limit + 1),
	})
	if err != nil {
		return nil, "", apperr.Internal(err)
	}
	return page(rows, f.Limit)
}

// page fetches limit+1 rows to know whether another page exists without COUNT(*).
func page(rows []dbgen.AuditLog, limit int) ([]LogDTO, string, error) {
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = strconv.FormatInt(rows[len(rows)-1].ID, 10)
	}
	out := make([]LogDTO, len(rows))
	for i, r := range rows {
		out[i] = ToDTO(r)
	}
	return out, next, nil
}
