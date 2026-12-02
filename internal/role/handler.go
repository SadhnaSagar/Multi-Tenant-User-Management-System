package role

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// ListPermissions godoc
// @Summary      Permission catalogue
// @Description  All permissions (resource:action) that roles can be composed of.
// @Tags         Permissions
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Success      200 {object} httpx.DataResponse[[]role.PermissionDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /permissions [get]
func (h *Handler) ListPermissions(c *gin.Context) {
	res, err := h.svc.ListPermissions(c.Request.Context())
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type listQuery struct {
	httpx.PageQuery
	Search string `form:"search" binding:"max=100"`
}

// List godoc
// @Summary      List roles
// @Tags         Roles
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        search query string false "Name contains"
// @Param        page   query int    false "Page (default 1)"
// @Param        limit  query int    false "Page size (1-100, default 20)"
// @Success      200 {object} httpx.PageResponse[role.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /roles [get]
func (h *Handler) List(c *gin.Context) {
	var q listQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	q.PageQuery = q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, ListFilter{Search: q.Search, Page: q.PageQuery})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, q.PageQuery, total))
}

// Get godoc
// @Summary      Get a role (with permissions)
// @Description  Returns an ETag; send it back in If-Match on PATCH/PUT for optimistic locking.
// @Tags         Roles
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "Role id"
// @Success      200 {object} httpx.DataResponse[role.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody "not found (also for roles of other organizations)"
// @Router       /roles/{id} [get]
func (h *Handler) Get(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Get(c.Request.Context(), authz.MustPrincipal(c).TenantID, id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.OK(c, res)
}

type CreateRoleRequest struct {
	Name        string   `json:"name" binding:"required,min=2,max=100" example:"Manager"`
	Description string   `json:"description" binding:"max=500" example:"Manages users, cannot delete"`
	Permissions []string `json:"permissions" binding:"max=100,dive,max=50" example:"user:create,user:read,user:update"`
}

// Create godoc
// @Summary      Create a role
// @Description  You can only include permissions you hold yourself (privilege-escalation guard).
// @Tags         Roles
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
// @Param        body body CreateRoleRequest true "Role"
// @Success      201 {object} httpx.DataResponse[role.RoleDTO]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody "FORBIDDEN or PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "ROLE_NAME_TAKEN"
// @Router       /roles [post]
func (h *Handler) Create(c *gin.Context) {
	var req CreateRoleRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInput{Name: req.Name, Description: req.Description, Permissions: req.Permissions})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.Created(c, res)
}

type UpdateRoleRequest struct {
	Name        *string `json:"name" binding:"omitempty,min=2,max=100" example:"Senior Manager"`
	Description *string `json:"description" binding:"omitempty,max=500"`
}

// Update godoc
// @Summary      Rename / describe a role
// @Tags         Roles
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id       path   string true  "Role id"
// @Param        If-Match header string false "ETag from GET (optimistic locking)"
// @Param        body     body   UpdateRoleRequest true "Fields to change"
// @Success      200 {object} httpx.DataResponse[role.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /roles/{id} [patch]
func (h *Handler) Update(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req UpdateRoleRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.Update(c.Request.Context(), authz.MustPrincipal(c), id, UpdateInput{Name: req.Name, Description: req.Description, IfMatch: ifMatch})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.OK(c, res)
}

type SetPermissionsRequest struct {
	Permissions []string `json:"permissions" binding:"max=100,dive,max=50" example:"user:create,user:read"`
}

// SetPermissions godoc
// @Summary      Replace a role's permissions
// @Description  Ticks/unticks a row of the role x permission matrix. The caller must hold every permission being added or removed. Effective immediately for all users of the role.
// @Tags         Roles
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id       path   string true  "Role id"
// @Param        If-Match header string false "ETag from GET"
// @Param        body     body   SetPermissionsRequest true "Full permission list"
// @Success      200 {object} httpx.DataResponse[role.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "OWNER_ROLE_PROTECTED"
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /roles/{id}/permissions [put]
func (h *Handler) SetPermissions(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req SetPermissionsRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.SetPermissions(c.Request.Context(), authz.MustPrincipal(c), id, req.Permissions, ifMatch)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.OK(c, res)
}

// Delete godoc
// @Summary      Delete a role
// @Description  Removes the role from every user who has it. The Owner role cannot be deleted.
// @Tags         Roles
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "Role id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "OWNER_ROLE_PROTECTED"
// @Router       /roles/{id} [delete]
func (h *Handler) Delete(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "role")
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

type CloneRoleRequest struct {
	Name string `json:"name" binding:"required,min=2,max=100" example:"Manager (copy)"`
}

// Clone godoc
// @Summary      Clone a role
// @Tags         Roles
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id   path string true "Source role id"
// @Param        body body CloneRoleRequest true "New name"
// @Success      201 {object} httpx.DataResponse[role.RoleDTO]
// @Failure      409 {object} httpx.ErrorBody "ROLE_NAME_TAKEN"
// @Router       /roles/{id}/clone [post]
func (h *Handler) Clone(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req CloneRoleRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Clone(c.Request.Context(), authz.MustPrincipal(c), id, req.Name)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

// Matrix godoc
// @Summary      Role x permission matrix
// @Description  Every role of the organization against the permission catalogue, grouped by resource. Designed for a tick-box UI.
// @Tags         Roles
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Success      200 {object} httpx.DataResponse[role.Matrix]
// @Router       /roles/matrix [get]
func (h *Handler) Matrix(c *gin.Context) {
	res, err := h.svc.Matrix(c.Request.Context(), authz.MustPrincipal(c).TenantID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// UserRoles godoc
// @Summary      A member's roles
// @Tags         Role assignments
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[[]role.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/roles [get]
func (h *Handler) UserRoles(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.UserRoles(c.Request.Context(), authz.MustPrincipal(c).TenantID, id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type SetUserRolesRequest struct {
	RoleIDs []uuid.UUID `json:"role_ids" binding:"max=50" swaggertype:"array,string"`
}

// SetUserRoles godoc
// @Summary      Replace a member's roles
// @Description  The caller must hold every permission of the roles being added or removed. The last active owner cannot lose the Owner role.
// @Tags         Role assignments
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id   path string true "User id"
// @Param        body body SetUserRolesRequest true "Complete list of role ids"
// @Success      200 {object} httpx.DataResponse[[]role.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id}/roles [put]
func (h *Handler) SetUserRoles(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	var req SetUserRolesRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SetUserRoles(c.Request.Context(), authz.MustPrincipal(c), id, req.RoleIDs)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// AssignRole godoc
// @Summary      Assign one role
// @Tags         Role assignments
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id     path string true "User id"
// @Param        roleId path string true "Role id"
// @Success      200 {object} httpx.DataResponse[[]role.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/roles/{roleId} [post]
func (h *Handler) AssignRole(c *gin.Context) {
	uid, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	rid, err := httpx.ParamUUID(c, "roleId", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.AssignRole(c.Request.Context(), authz.MustPrincipal(c), uid, rid)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// UnassignRole godoc
// @Summary      Remove one role
// @Tags         Role assignments
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id     path string true "User id"
// @Param        roleId path string true "Role id"
// @Success      200 {object} httpx.DataResponse[[]role.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id}/roles/{roleId} [delete]
func (h *Handler) UnassignRole(c *gin.Context) {
	uid, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	rid, err := httpx.ParamUUID(c, "roleId", "role")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.UnassignRole(c.Request.Context(), authz.MustPrincipal(c), uid, rid)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}
