// Audit controller: records and serves the audit trail. Entries are written with
// the same transaction (Querier) as the change they describe, so a change can
// never be committed without its audit record, or vice versa.

package controller

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/reqctx"
)

type AuditController struct{ svc *AuditService }

func NewAuditController(svc *AuditService) *AuditController { return &AuditController{svc: svc} }

type auditListQuery struct {
	Action     string `form:"action"`
	ActorID    string `form:"actor_id" binding:"omitempty,uuid"`
	TargetType string `form:"target_type"`
	TargetID   string `form:"target_id"`
	From       string `form:"from"`
	To         string `form:"to"`
	TenantID   string `form:"tenant_id" binding:"omitempty,uuid"`
	Cursor     string `form:"cursor"`
	Limit      int    `form:"limit" binding:"omitempty,gte=1,lte=200"`
}

func (q auditListQuery) filter() (Filter, error) {
	from, err := httpx.ParseTime(q.From)
	if err != nil {
		return Filter{}, err
	}
	to, err := httpx.ParseTime(q.To)
	if err != nil {
		return Filter{}, err
	}
	f := Filter{
		Action: httpx.OptString(q.Action), TargetType: httpx.OptString(q.TargetType),
		TargetID: httpx.OptString(q.TargetID), From: from, To: to, Cursor: q.Cursor, Limit: q.Limit,
	}
	if f.Limit == 0 {
		f.Limit = 50
	}
	if q.ActorID != "" {
		id := uuid.MustParse(q.ActorID)
		f.ActorID = &id
	}
	if q.TenantID != "" {
		id := uuid.MustParse(q.TenantID)
		f.TenantID = &id
	}
	return f, nil
}

// List godoc
// @Summary      List audit logs
// @Description  Newest first, cursor-paginated (pass next_cursor as cursor). Filters are combinable.
// @Tags         Audit logs
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        action       query string false "Exact action, e.g. user.created"
// @Param        actor_id     query string false "Actor id (uuid)"
// @Param        target_type  query string false "Target type, e.g. user, role"
// @Param        target_id    query string false "Target id"
// @Param        from         query string false "From (RFC3339, inclusive)"
// @Param        to           query string false "To (RFC3339, exclusive)"
// @Param        cursor       query string false "Cursor from previous page"
// @Param        limit        query int    false "Page size (1-200, default 50)"
// @Success      200 {object} httpx.CursorResponse[controller.LogDTO]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Router       /audit-logs [get]
func (h *AuditController) List(c *gin.Context) {
	var q auditListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	f, err := q.filter()
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	f.TenantID = nil // tenant always comes from the token
	p := authz.MustPrincipal(c)
	items, next, err := h.svc.ListTenant(c.Request.Context(), p.TenantID, f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.CursorResponse[LogDTO]{Data: items, NextCursor: next})
}

// Export godoc
// @Summary      Export audit logs as CSV
// @Description  Streams all matching entries (max 100k rows) as CSV.
// @Tags         Audit logs
// @Produce      text/csv
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        action   query string false "Exact action"
// @Param        from     query string false "From (RFC3339)"
// @Param        to       query string false "To (RFC3339)"
// @Success      200 {string} string "CSV file"
// @Failure      403 {object} httpx.ErrorBody
// @Router       /audit-logs/export [get]
func (h *AuditController) Export(c *gin.Context) {
	var q auditListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	f, err := q.filter()
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	f.TenantID, f.Cursor, f.Limit = nil, "", 1000
	p := authz.MustPrincipal(c)

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="audit-logs-%s.csv"`, time.Now().UTC().Format("20060102-150405")))
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"id", "created_at", "action", "actor_type", "actor_id", "actor_email", "target_type", "target_id", "ip_address", "request_id", "metadata"})
	const maxRows = 100_000
	written := 0
	for written < maxRows {
		items, next, err := h.svc.ListTenant(c.Request.Context(), p.TenantID, f)
		if err != nil {
			// Headers are already sent; abort the stream so the client sees a truncated file.
			_ = c.Error(err)
			return
		}
		for _, it := range items {
			actorID := ""
			if it.Actor.ID != nil {
				actorID = it.Actor.ID.String()
			}
			_ = w.Write([]string{it.ID, it.CreatedAt.Format(time.RFC3339), it.Action, it.Actor.Type, actorID,
				safeCSV(it.Actor.Email), it.Target.Type, it.Target.ID, it.IPAddress, it.RequestID, safeCSV(string(it.Metadata))})
		}
		written += len(items)
		w.Flush()
		if next == "" {
			break
		}
		f.Cursor = next
	}
	w.Flush()
}

// ListPlatform godoc
// @Summary      List audit logs across all organizations (super-admin)
// @Tags         Platform
// @Produce      json
// @Security     BearerAuth
// @Param        tenant_id  query string false "Filter by organization id"
// @Param        action     query string false "Exact action"
// @Param        actor_id   query string false "Actor id"
// @Param        cursor     query string false "Cursor"
// @Param        limit      query int    false "Page size"
// @Success      200 {object} httpx.CursorResponse[controller.LogDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /platform/audit-logs [get]
func (h *AuditController) ListPlatform(c *gin.Context) {
	var q auditListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	f, err := q.filter()
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	items, next, err := h.svc.ListPlatform(c.Request.Context(), f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.CursorResponse[LogDTO]{Data: items, NextCursor: next})
}

// safeCSV neutralises spreadsheet formula injection (=, +, -, @ prefixes).
func safeCSV(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@') {
		return "'" + s
	}
	return s
}

// SafeCSV is exported for other modules' exports.
func SafeCSV(s string) string { return safeCSV(s) }

type AuditService struct{ repo AuditStore }

func NewAuditService(repo AuditStore) *AuditService { return &AuditService{repo: repo} }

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

func ToDTO(l model.AuditLog) LogDTO {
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
func (s *AuditService) ListTenant(ctx context.Context, tenantID uuid.UUID, f Filter) ([]LogDTO, string, error) {
	before, err := parseCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.repo.ListTenantAuditLogs(ctx, model.ListTenantAuditLogsParams{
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
func (s *AuditService) ListPlatform(ctx context.Context, f Filter) ([]LogDTO, string, error) {
	before, err := parseCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.repo.ListPlatformAuditLogs(ctx, model.ListPlatformAuditLogsParams{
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
func page(rows []model.AuditLog, limit int) ([]LogDTO, string, error) {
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

// Audit actions. Naming: <resource>.<event>.
const (
	ActionLoginSucceeded       = "auth.login.succeeded"
	ActionLoginFailed          = "auth.login.failed"
	ActionAccountLocked        = "auth.account.locked"
	ActionMFAFailed            = "auth.mfa.failed"
	ActionLogout               = "auth.logout"
	ActionTenantSwitched       = "auth.tenant_switched"
	ActionRefreshReuse         = "auth.refresh_token.reuse_detected"
	ActionSessionRevoked       = "auth.session.revoked"
	ActionPasswordResetRequest = "auth.password_reset.requested"
	ActionPasswordResetDone    = "auth.password_reset.completed"

	ActionUserCreated         = "user.created"
	ActionUserUpdated         = "user.updated"
	ActionUserDeleted         = "user.deleted"
	ActionUserPasswordChanged = "user.password_changed"
	ActionUserMFAEnabled      = "user.mfa_enabled"
	ActionUserMFADisabled     = "user.mfa_disabled"
	ActionUserSessionsRevoked = "user.sessions_revoked"
	ActionUserUnlocked        = "user.unlocked"
	ActionUserGlobalDeleted   = "user.global_deleted"

	ActionRoleCreated            = "role.created"
	ActionRoleUpdated            = "role.updated"
	ActionRoleDeleted            = "role.deleted"
	ActionRoleCloned             = "role.cloned"
	ActionRolePermissionsChanged = "role.permissions_changed"
	ActionRoleAssignmentChanged  = "role.assignment_changed"

	ActionTenantCreated         = "tenant.created"
	ActionTenantUpdated         = "tenant.updated"
	ActionTenantSuspended       = "tenant.suspended"
	ActionTenantActivated       = "tenant.activated"
	ActionTenantSettingsUpdated = "tenant.settings_updated"

	ActionInvitationCreated  = "invitation.created"
	ActionInvitationResent   = "invitation.resent"
	ActionInvitationRevoked  = "invitation.revoked"
	ActionInvitationAccepted = "invitation.accepted"
	ActionInvitationImport   = "invitation.bulk_import"

	ActionAPIKeyCreated = "apikey.created"
	ActionAPIKeyRevoked = "apikey.revoked"
)

// Entry describes one auditable event.
type Entry struct {
	TenantID   *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Metadata   map[string]any

	// Actor overrides. When nil the actor is taken from the principal in the
	// context; anonymous events (failed login) set ActorEmail only.
	Actor      *authz.Principal
	ActorID    *uuid.UUID
	ActorEmail string
	ActorType  string
}

// Writer is the persistence port the recorder needs; every domain
// store includes it so audit rows join the domain's transaction.
type Writer interface {
	InsertAuditLog(ctx context.Context, arg model.InsertAuditLogParams) error
}

// Recorder writes audit entries.
type Recorder struct{}

func NewRecorder() *Recorder { return &Recorder{} }

// Record inserts an entry using q, which should be the transaction of the
// change being audited.
func (r *Recorder) Record(ctx context.Context, q Writer, e Entry) error {
	meta := reqctx.From(ctx)
	md := e.Metadata
	if md == nil {
		md = map[string]any{}
	}
	raw, err := json.Marshal(md)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	actorType, actorID, actorEmail := "anonymous", e.ActorID, e.ActorEmail
	p := e.Actor
	if p == nil {
		if cp, ok := authz.PrincipalFrom(ctx); ok {
			p = &cp
		}
	}
	if p != nil {
		actorType = string(p.Type)
		id := p.ActorID()
		actorID = &id
		actorEmail = p.Email
	}
	if e.ActorType != "" {
		actorType = e.ActorType
	}
	if actorID != nil && *actorID == uuid.Nil {
		actorID = nil
	}

	return q.InsertAuditLog(ctx, model.InsertAuditLogParams{
		TenantID:   e.TenantID,
		ActorType:  actorType,
		ActorID:    actorID,
		ActorEmail: actorEmail,
		Action:     e.Action,
		TargetType: e.TargetType,
		TargetID:   e.TargetID,
		Metadata:   raw,
		IpAddress:  meta.IP,
		UserAgent:  auditTruncate(meta.UserAgent, 512),
		RequestID:  meta.RequestID,
	})
}

func auditTruncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// TenantPtr is a helper for the common case of a tenant-scoped entry.
func TenantPtr(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// AuditStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type AuditStore interface {
	ListTenantAuditLogs(ctx context.Context, arg model.ListTenantAuditLogsParams) ([]model.AuditLog, error)
	ListPlatformAuditLogs(ctx context.Context, arg model.ListPlatformAuditLogsParams) ([]model.AuditLog, error)
}

// Compile-time check that model.Queries implements the interface.
var _ AuditStore = (*model.Queries)(nil)
