package audit

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type listQuery struct {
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

func (q listQuery) filter() (Filter, error) {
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
// @Success      200 {object} httpx.CursorResponse[audit.LogDTO]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Router       /audit-logs [get]
func (h *Handler) List(c *gin.Context) {
	var q listQuery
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
func (h *Handler) Export(c *gin.Context) {
	var q listQuery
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
// @Success      200 {object} httpx.CursorResponse[audit.LogDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /platform/audit-logs [get]
func (h *Handler) ListPlatform(c *gin.Context) {
	var q listQuery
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
