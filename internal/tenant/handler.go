package tenant

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// ---------------------------------------------------------------------------
// Platform (super-admin)
// ---------------------------------------------------------------------------

type OwnerRequest struct {
	Email    string `json:"email" binding:"required,email,max=320" example:"founder@initech.test"`
	FullName string `json:"full_name" binding:"max=200" example:"Iris Founder"`
	Password string `json:"password" binding:"max=128" example:"Passw0rd!"`
}

type CreateTenantRequest struct {
	Name  string       `json:"name" binding:"required,min=2,max=200" example:"Initech"`
	Code  string       `json:"code" binding:"required,slug" example:"initech"`
	Owner OwnerRequest `json:"owner" binding:"required"`
}

// Create godoc
// @Summary      Create an organization with its first owner (super-admin)
// @Description  Creates the organization, its protected Owner role and the first owner in one transaction. If the owner e-mail already has an account it is added directly; otherwise an account is created with the given password (required).
// @Tags         Platform
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CreateTenantRequest true "Organization"
// @Success      201 {object} httpx.DataResponse[tenant.CreateResult]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "TENANT_CODE_TAKEN"
// @Router       /platform/tenants [post]
func (h *Handler) Create(c *gin.Context) {
	var req CreateTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInput{Name: req.Name, Code: req.Code,
		Owner: OwnerInput{Email: req.Owner.Email, FullName: req.Owner.FullName, Password: req.Owner.Password}})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

type listQuery struct {
	httpx.PageQuery
	Status string `form:"status" binding:"omitempty,oneof=active suspended"`
	Search string `form:"search" binding:"max=100"`
}

// List godoc
// @Summary      List organizations (super-admin)
// @Tags         Platform
// @Produce      json
// @Security     BearerAuth
// @Param        status query string false "active | suspended"
// @Param        search query string false "Name or code contains"
// @Param        page   query int false "Page"
// @Param        limit  query int false "Page size"
// @Success      200 {object} httpx.PageResponse[tenant.TenantDTO]
// @Router       /platform/tenants [get]
func (h *Handler) List(c *gin.Context) {
	var q listQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	page := q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), ListFilter{Status: q.Status, Search: q.Search, Page: page})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, page, total))
}

// Get godoc
// @Summary      Get an organization (super-admin)
// @Tags         Platform
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "Organization id"
// @Success      200 {object} httpx.DataResponse[tenant.TenantDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/tenants/{id} [get]
func (h *Handler) Get(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "organization")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Get(c.Request.Context(), id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type PlatformUpdateTenantRequest struct {
	Name *string `json:"name" binding:"omitempty,min=2,max=200" example:"Initech Ltd"`
}

// PlatformUpdate godoc
// @Summary      Rename an organization (super-admin)
// @Tags         Platform
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path   string true "Organization id"
// @Param        body     body   PlatformUpdateTenantRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[tenant.TenantDTO]
// @Router       /platform/tenants/{id} [patch]
func (h *Handler) PlatformUpdate(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "organization")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req PlatformUpdateTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if req.Name == nil {
		httpx.Fail(c, apperr.Invalid("nothing to update"))
		return
	}
	res, err := h.svc.Rename(c.Request.Context(), id, *req.Name, true)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type StatusRequest struct {
	Status string `json:"status" binding:"required,oneof=active suspended" example:"suspended"`
}

// SetStatus godoc
// @Summary      Suspend or activate an organization (super-admin)
// @Description  Suspension immediately revokes every session and blocks all tokens and API keys of the organization (401 TENANT_SUSPENDED).
// @Tags         Platform
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id   path string true "Organization id"
// @Param        body body StatusRequest true "New status"
// @Success      200 {object} httpx.DataResponse[tenant.TenantDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/tenants/{id}/status [put]
func (h *Handler) SetStatus(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "organization")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req StatusRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SetStatus(c.Request.Context(), id, req.Status)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// ---------------------------------------------------------------------------
// Current organization (tenant-scoped)
// ---------------------------------------------------------------------------

// Current godoc
// @Summary      Current organization
// @Tags         Organization
// @Produce      json
// @Security     BearerAuth
// @Success      200 {object} httpx.DataResponse[tenant.TenantDTO]
// @Router       /tenant [get]
func (h *Handler) Current(c *gin.Context) {
	res, err := h.svc.Get(c.Request.Context(), authz.MustPrincipal(c).TenantID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type UpdateTenantRequest struct {
	Name string `json:"name" binding:"required,min=2,max=200" example:"NeoSoft Technologies Ltd"`
}

// UpdateCurrent godoc
// @Summary      Rename the current organization
// @Tags         Organization
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateTenantRequest true "New name"
// @Success      200 {object} httpx.DataResponse[tenant.TenantDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /tenant [patch]
func (h *Handler) UpdateCurrent(c *gin.Context) {
	var req UpdateTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Rename(c.Request.Context(), authz.MustPrincipal(c).TenantID, req.Name, false)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}
