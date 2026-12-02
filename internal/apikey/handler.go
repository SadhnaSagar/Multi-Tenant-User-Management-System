package apikey

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type CreateAPIKeyRequest struct {
	Name          string   `json:"name" binding:"required,min=2,max=100" example:"CRM sync"`
	Permissions   []string `json:"permissions" binding:"required,min=1,max=50,dive,max=50" example:"user:read,user:create"`
	ExpiresInDays int      `json:"expires_in_days" binding:"omitempty,gte=1,lte=730" example:"90"`
}

// Create godoc
// @Summary      Create an API key
// @Description  The secret is returned ONCE. Use it as header "X-API-Key: <key>" (or "Authorization: ApiKey <key>"). You can only grant permissions you hold. API keys cannot manage API keys or call /me endpoints.
// @Tags         API keys
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
// @Param        body body CreateAPIKeyRequest true "Key"
// @Success      201 {object} httpx.DataResponse[apikey.CreatedKeyDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Router       /api-keys [post]
func (h *Handler) Create(c *gin.Context) {
	var req CreateAPIKeyRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInput{Name: req.Name, Permissions: req.Permissions, ExpiresInDays: req.ExpiresInDays})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

// List godoc
// @Summary      List API keys
// @Tags         API keys
// @Produce      json
// @Security     BearerAuth
// @Param        page  query int false "Page"
// @Param        limit query int false "Page size"
// @Success      200 {object} httpx.PageResponse[apikey.KeyDTO]
// @Router       /api-keys [get]
func (h *Handler) List(c *gin.Context) {
	var q httpx.PageQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	q = q.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, q)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, q, total))
}

// Revoke godoc
// @Summary      Revoke an API key
// @Description  Takes effect immediately.
// @Tags         API keys
// @Security     BearerAuth
// @Param        id path string true "API key id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Router       /api-keys/{id} [delete]
func (h *Handler) Revoke(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "API key")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.Revoke(c.Request.Context(), authz.MustPrincipal(c), id); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}
