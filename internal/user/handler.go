package user

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type listQuery struct {
	httpx.PageQuery
	Search string `form:"search" binding:"max=100"`
	Status string `form:"status" binding:"omitempty,oneof=active disabled"`
	RoleID string `form:"role_id" binding:"omitempty,uuid"`
	Sort   string `form:"sort" binding:"omitempty,oneof=email -email name -name created_at -created_at"`
}

func (q listQuery) filter() ListFilter {
	f := ListFilter{Search: q.Search, Status: q.Status, Sort: q.Sort, Page: q.PageQuery.Normalize()}
	if q.RoleID != "" {
		id := uuid.MustParse(q.RoleID)
		f.RoleID = &id
	}
	return f
}

// List godoc
// @Summary      List users of the organization
// @Description  Paginated; filter by search (e-mail/name contains), status and role; sort by email, name or created_at (prefix '-' for descending; default newest first).
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Param        search  query string false "E-mail or name contains"
// @Param        status  query string false "active | disabled"
// @Param        role_id query string false "Only users with this role"
// @Param        sort    query string false "email | -email | name | -name | created_at | -created_at"
// @Param        page    query int    false "Page (default 1)"
// @Param        limit   query int    false "Page size (1-100, default 20)"
// @Success      200 {object} httpx.PageResponse[user.UserDTO]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Router       /users [get]
func (h *Handler) List(c *gin.Context) {
	var q listQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	f := q.filter()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, f.Page, total))
}

// Get godoc
// @Summary      Get a user
// @Description  Users of other organizations return 404.
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[user.UserDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id} [get]
func (h *Handler) Get(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Get(c.Request.Context(), authz.MustPrincipal(c).TenantID, id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type CreateUserRequest struct {
	Email    string      `json:"email" binding:"required,email,max=320" example:"new.user@neosofttech.test"`
	FullName string      `json:"full_name" binding:"required,min=1,max=200" example:"New User"`
	Password string      `json:"password" binding:"max=128" example:"Str0ng!Passw0rd"`
	RoleIDs  []uuid.UUID `json:"role_ids" binding:"max=50" swaggertype:"array,string"`
}

// Create godoc
// @Summary      Create a user
// @Description  Adds a person to this organization. A new account is created with the given password; if an account already exists for the e-mail (e.g. in another organization), that person is added as a member and keeps their existing password.
// @Tags         Users
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CreateUserRequest true "User"
// @Success      201 {object} httpx.DataResponse[user.UserDTO]
// @Failure      400 {object} httpx.ErrorBody "VALIDATION_ERROR or WEAK_PASSWORD"
// @Failure      403 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "ALREADY_MEMBER"
// @Router       /users [post]
func (h *Handler) Create(c *gin.Context) {
	var req CreateUserRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInput{Email: req.Email, FullName: req.FullName, Password: req.Password, RoleIDs: req.RoleIDs})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

type UpdateUserRequest struct {
	FullName *string `json:"full_name" binding:"omitempty,min=1,max=200" example:"Ravi K."`
	Status   *string `json:"status" binding:"omitempty,oneof=active disabled" example:"disabled"`
}

// Update godoc
// @Summary      Update a user
// @Description  Change name and/or status in this organization. Disabling signs the user out of this organization immediately.
// @Tags         Users
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path   string true  "User id"
// @Param        body     body   UpdateUserRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[user.UserDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id} [patch]
func (h *Handler) Update(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req UpdateUserRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Update(c.Request.Context(), authz.MustPrincipal(c), id, UpdateInput{FullName: req.FullName, Status: req.Status})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// Delete godoc
// @Summary      Remove a user from the organization (soft delete)
// @Description  The membership is soft-deleted, roles removed and sessions revoked. The person's account and other memberships are unaffected; they can be re-invited later.
// @Tags         Users
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id} [delete]
func (h *Handler) Delete(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.Delete(c.Request.Context(), authz.MustPrincipal(c), id); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

// ---------------------------------------------------------------------------
// Platform (super-admin) endpoints
// ---------------------------------------------------------------------------

type platformListQuery struct {
	httpx.PageQuery
	Search string `form:"search" binding:"max=100"`
}

// PlatformList godoc
// @Summary      List all accounts (super-admin)
// @Tags         Platform
// @Produce      json
// @Security     BearerAuth
// @Param        search query string false "E-mail or name contains"
// @Param        page   query int false "Page"
// @Param        limit  query int false "Page size"
// @Success      200 {object} httpx.PageResponse[user.AccountDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /platform/users [get]
func (h *Handler) PlatformList(c *gin.Context) {
	var q platformListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	page := q.PageQuery.Normalize()
	items, total, err := h.svc.PlatformList(c.Request.Context(), q.Search, page)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, page, total))
}

// PlatformGet godoc
// @Summary      Get an account with memberships (super-admin)
// @Tags         Platform
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[user.AccountDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/users/{id} [get]
func (h *Handler) PlatformGet(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.PlatformGet(c.Request.Context(), id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type PlatformUpdateUserRequest struct {
	Email    *string `json:"email" binding:"omitempty,email,max=320"`
	FullName *string `json:"full_name" binding:"omitempty,min=1,max=200"`
	Status   *string `json:"status" binding:"omitempty,oneof=active disabled"`
}

// PlatformUpdate godoc
// @Summary      Update an account's e-mail, name or status (super-admin)
// @Tags         Platform
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path   string true "User id"
// @Param        body     body   PlatformUpdateUserRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[user.AccountDTO]
// @Failure      409 {object} httpx.ErrorBody "ALREADY_MEMBER"
// @Router       /platform/users/{id} [patch]
func (h *Handler) PlatformUpdate(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req PlatformUpdateUserRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.PlatformUpdate(c.Request.Context(), authz.MustPrincipal(c), id, PlatformUpdateInput{Email: req.Email, FullName: req.FullName, Status: req.Status})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type SetPasswordRequest struct {
	Password string `json:"password" binding:"required,max=128"`
}

// PlatformSetPassword godoc
// @Summary      Set an account's password (super-admin)
// @Description  Signs the user out everywhere.
// @Tags         Platform
// @Accept       json
// @Security     BearerAuth
// @Param        id   path string true "User id"
// @Param        body body SetPasswordRequest true "New password"
// @Success      204
// @Failure      400 {object} httpx.ErrorBody "WEAK_PASSWORD"
// @Router       /platform/users/{id}/password [put]
func (h *Handler) PlatformSetPassword(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req SetPasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.PlatformSetPassword(c.Request.Context(), authz.MustPrincipal(c), id, req.Password); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

// PlatformDelete godoc
// @Summary      Delete an account globally (super-admin, soft delete)
// @Tags         Platform
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/users/{id} [delete]
func (h *Handler) PlatformDelete(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.PlatformDelete(c.Request.Context(), authz.MustPrincipal(c), id); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}
