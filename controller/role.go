// Role controller: manages tenant-specific roles, their permissions (RBAC),
// the role x permission matrix and user-role assignments.

package controller

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
)

type RoleController struct{ svc *RoleService }

func NewRoleController(svc *RoleService) *RoleController { return &RoleController{svc: svc} }

// ListPermissions godoc
// @Summary      Permission catalogue
// @Description  All permissions (resource:action) that roles can be composed of.
// @Tags         Permissions
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Success      200 {object} httpx.DataResponse[[]controller.PermissionDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /permissions [get]
func (h *RoleController) ListPermissions(c *gin.Context) {
	res, err := h.svc.ListPermissions(c.Request.Context())
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type roleListQuery struct {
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
// @Success      200 {object} httpx.PageResponse[controller.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /roles [get]
func (h *RoleController) List(c *gin.Context) {
	var q roleListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	q.PageQuery = q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, RoleListFilter{Search: q.Search, Page: q.PageQuery})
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
// @Success      200 {object} httpx.DataResponse[controller.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody "not found (also for roles of other organizations)"
// @Router       /roles/{id} [get]
func (h *RoleController) Get(c *gin.Context) {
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
// @Success      201 {object} httpx.DataResponse[controller.RoleDTO]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody "FORBIDDEN or PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "ROLE_NAME_TAKEN"
// @Router       /roles [post]
func (h *RoleController) Create(c *gin.Context) {
	var req CreateRoleRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateRoleInput{Name: req.Name, Description: req.Description, Permissions: req.Permissions})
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
// @Success      200 {object} httpx.DataResponse[controller.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /roles/{id} [patch]
func (h *RoleController) Update(c *gin.Context) {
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
	res, err := h.svc.Update(c.Request.Context(), authz.MustPrincipal(c), id, UpdateRoleInput{Name: req.Name, Description: req.Description, IfMatch: ifMatch})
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
// @Success      200 {object} httpx.DataResponse[controller.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "OWNER_ROLE_PROTECTED"
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /roles/{id}/permissions [put]
func (h *RoleController) SetPermissions(c *gin.Context) {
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
func (h *RoleController) Delete(c *gin.Context) {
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
// @Success      201 {object} httpx.DataResponse[controller.RoleDTO]
// @Failure      409 {object} httpx.ErrorBody "ROLE_NAME_TAKEN"
// @Router       /roles/{id}/clone [post]
func (h *RoleController) Clone(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.Matrix]
// @Router       /roles/matrix [get]
func (h *RoleController) Matrix(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]controller.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/roles [get]
func (h *RoleController) UserRoles(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]controller.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id}/roles [put]
func (h *RoleController) SetUserRoles(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]controller.RoleDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/roles/{roleId} [post]
func (h *RoleController) AssignRole(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]controller.RoleDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id}/roles/{roleId} [delete]
func (h *RoleController) UnassignRole(c *gin.Context) {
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

// RoleInvalidator drops cached authorization decisions of a tenant.
type RoleInvalidator interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
}

type RoleService struct {
	repo  RoleStore
	tx    model.Tx[RoleStore]
	authz RoleInvalidator
	audit *Recorder
}

func NewRoleService(repo RoleStore, tx model.Tx[RoleStore], inv RoleInvalidator, rec *Recorder) *RoleService {
	return &RoleService{repo: repo, tx: tx, authz: inv, audit: rec}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type PermissionDTO struct {
	Code        string `json:"code" example:"user:create"`
	Resource    string `json:"resource" example:"user"`
	Action      string `json:"action" example:"create"`
	Description string `json:"description" example:"Create users in the organization"`
}

type RoleDTO struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name" example:"Manager"`
	Description string    `json:"description" example:"Can manage users but not delete them"`
	IsOwner     bool      `json:"is_owner"`
	UserCount   int32     `json:"user_count" example:"4"`
	Permissions []string  `json:"permissions,omitempty" example:"user:create,user:read,user:update"`
	Version     int32     `json:"version" example:"3"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ResourceGroup struct {
	Resource string          `json:"resource" example:"user"`
	Actions  []PermissionDTO `json:"actions"`
}

type MatrixRole struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	IsOwner     bool      `json:"is_owner"`
	Permissions []string  `json:"permissions"`
}

// Matrix is the role x permission table (rows = roles, columns = permissions).
type Matrix struct {
	Resources []ResourceGroup `json:"resources"`
	Roles     []MatrixRole    `json:"roles"`
}

// ---------------------------------------------------------------------------
// Permissions catalogue
// ---------------------------------------------------------------------------

func (s *RoleService) ListPermissions(ctx context.Context) ([]PermissionDTO, error) {
	ps, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]PermissionDTO, len(ps))
	for i, p := range ps {
		out[i] = PermissionDTO{Code: p.Code, Resource: p.Resource, Action: p.Action, Description: p.Description}
	}
	return out, nil
}

func (s *RoleService) allCodes(ctx context.Context) ([]string, error) {
	ps, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Code
	}
	return out, nil
}

func (s *RoleService) validateCodes(ctx context.Context, codes []string) ([]string, error) {
	codes = authz.Dedupe(codes)
	if len(codes) == 0 {
		return codes, nil
	}
	n, err := s.repo.CountPermissionsByCodes(ctx, codes)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if int(n) != len(codes) {
		return nil, apperr.Invalid("one or more permission codes do not exist; see GET /permissions")
	}
	return codes, nil
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

type RoleListFilter struct {
	Search string
	Page   httpx.PageQuery
}

func (s *RoleService) List(ctx context.Context, tenantID uuid.UUID, f RoleListFilter) ([]RoleDTO, int64, error) {
	search := httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListRoles(ctx, model.ListRolesParams{TenantID: tenantID, Search: search, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountRoles(ctx, model.CountRolesParams{TenantID: tenantID, Search: search})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]RoleDTO, len(rows))
	for i, r := range rows {
		out[i] = RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, UserCount: r.UserCount,
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	}
	return out, total, nil
}

func (s *RoleService) Get(ctx context.Context, tenantID, id uuid.UUID) (*RoleDTO, error) {
	r, err := s.repo.GetRole(ctx, model.GetRoleParams{TenantID: tenantID, ID: id})
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("role") // includes roles of other tenants
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return s.detail(ctx, s.repo, r)
}

func (s *RoleService) detail(ctx context.Context, repo RoleStore, r model.Role) (*RoleDTO, error) {
	var codes []string
	var err error
	if r.IsOwner {
		codes, err = s.allCodes(ctx)
	} else {
		codes, err = repo.ListRolePermissionCodes(ctx, r.ID)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	n, err := repo.CountRoleUsers(ctx, model.CountRoleUsersParams{TenantID: r.TenantID, RoleID: r.ID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, UserCount: n,
		Permissions: codes, Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}, nil
}

type CreateRoleInput struct {
	Name        string
	Description string
	Permissions []string
}

func (s *RoleService) Create(ctx context.Context, p authz.Principal, in CreateRoleInput) (*RoleDTO, error) {
	codes, err := s.validateCodes(ctx, in.Permissions)
	if err != nil {
		return nil, err
	}
	if err := authz.EnsureCanGrant(p, codes); err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r RoleStore) error {
		role, err := r.CreateRole(ctx, model.CreateRoleParams{TenantID: p.TenantID, Name: strings.TrimSpace(in.Name),
			Description: strings.TrimSpace(in.Description)})
		if err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, model.AddRolePermissionsParams{RoleID: role.ID, Codes: codes}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRoleCreated,
			TargetType: "role", TargetID: role.ID.String(),
			Metadata: map[string]any{"name": role.Name, "permissions": codes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

type UpdateRoleInput struct {
	Name        *string
	Description *string
	IfMatch     string // optional ETag
}

func (s *RoleService) Update(ctx context.Context, p authz.Principal, id uuid.UUID, in UpdateRoleInput) (*RoleDTO, error) {
	var out *RoleDTO
	err := s.tx.WithTx(ctx, func(r RoleStore) error {
		role, err := r.GetRoleForUpdate(ctx, model.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if model.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(role.Version) {
			return apperr.VersionMismatch()
		}
		name, desc := role.Name, role.Description
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
		}
		if in.Description != nil {
			desc = strings.TrimSpace(*in.Description)
		}
		updated, err := r.UpdateRole(ctx, model.UpdateRoleParams{TenantID: p.TenantID, ID: id, Name: name, Description: desc})
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if name != role.Name {
			changes["name"] = map[string]string{"from": role.Name, "to": name}
		}
		if desc != role.Description {
			changes["description"] = map[string]string{"from": role.Description, "to": desc}
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRoleUpdated,
			TargetType: "role", TargetID: id.String(), Metadata: map[string]any{"changes": changes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, updated)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

// SetPermissions replaces a role's permissions. The caller must hold every
// permission being added or removed.
func (s *RoleService) SetPermissions(ctx context.Context, p authz.Principal, id uuid.UUID, codes []string, ifMatch string) (*RoleDTO, error) {
	codes, err := s.validateCodes(ctx, codes)
	if err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r RoleStore) error {
		role, err := r.GetRoleForUpdate(ctx, model.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if model.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if role.IsOwner {
			return apperr.Conflict(apperr.CodeOwnerRoleProtected, "the Owner role always has every permission")
		}
		if ifMatch != "" && ifMatch != httpx.VersionTag(role.Version) {
			return apperr.VersionMismatch()
		}
		current, err := r.ListRolePermissionCodes(ctx, id)
		if err != nil {
			return err
		}
		added, removed := authz.Diff(current, codes)
		if err := authz.EnsureCanGrant(p, append(append([]string{}, added...), removed...)); err != nil {
			return err
		}
		if err := r.DeleteRolePermissions(ctx, id); err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, model.AddRolePermissionsParams{RoleID: id, Codes: codes}); err != nil {
				return err
			}
		}
		if err := r.BumpRoleVersion(ctx, model.BumpRoleVersionParams{TenantID: p.TenantID, ID: id}); err != nil {
			return err
		}
		role.Version++
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRolePermissionsChanged,
			TargetType: "role", TargetID: id.String(),
			Metadata: map[string]any{"name": role.Name, "added": added, "removed": removed}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return out, nil
}

func (s *RoleService) Delete(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	err := s.tx.WithTx(ctx, func(r RoleStore) error {
		role, err := r.GetRoleForUpdate(ctx, model.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if model.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if role.IsOwner {
			return apperr.Conflict(apperr.CodeOwnerRoleProtected, "the Owner role cannot be deleted")
		}
		codes, err := r.ListRolePermissionCodes(ctx, id)
		if err != nil {
			return err
		}
		if err := authz.EnsureCanGrant(p, codes); err != nil {
			return err
		}
		users, err := r.CountRoleUsers(ctx, model.CountRoleUsersParams{TenantID: p.TenantID, RoleID: id})
		if err != nil {
			return err
		}
		if _, err := r.DeleteRole(ctx, model.DeleteRoleParams{TenantID: p.TenantID, ID: id}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRoleDeleted,
			TargetType: "role", TargetID: id.String(),
			Metadata: map[string]any{"name": role.Name, "permissions": codes, "affected_users": users}})
	})
	if err != nil {
		return mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return nil
}

// Clone copies a role and its permissions under a new name.
func (s *RoleService) Clone(ctx context.Context, p authz.Principal, id uuid.UUID, name string) (*RoleDTO, error) {
	src, err := s.repo.GetRole(ctx, model.GetRoleParams{TenantID: p.TenantID, ID: id})
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("role")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var codes []string
	if src.IsOwner {
		codes, err = s.allCodes(ctx)
	} else {
		codes, err = s.repo.ListRolePermissionCodes(ctx, id)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if err := authz.EnsureCanGrant(p, codes); err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r RoleStore) error {
		role, err := r.CreateRole(ctx, model.CreateRoleParams{TenantID: p.TenantID, Name: strings.TrimSpace(name),
			Description: src.Description})
		if err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, model.AddRolePermissionsParams{RoleID: role.ID, Codes: codes}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRoleCloned,
			TargetType: "role", TargetID: role.ID.String(),
			Metadata: map[string]any{"source_role_id": id, "source_name": src.Name, "name": role.Name, "permissions": codes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

// Matrix returns every role of the tenant against the full permission catalogue.
func (s *RoleService) Matrix(ctx context.Context, tenantID uuid.UUID) (*Matrix, error) {
	perms, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	roles, err := s.repo.ListRoles(ctx, model.ListRolesParams{TenantID: tenantID, Lim: 1000, Off: 0})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	pairs, err := s.repo.ListTenantRolePermissions(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	byRole := map[uuid.UUID][]string{}
	for _, pr := range pairs {
		byRole[pr.RoleID] = append(byRole[pr.RoleID], pr.Code)
	}
	all := make([]string, len(perms))
	groups := []ResourceGroup{}
	idx := map[string]int{}
	for i, p := range perms {
		all[i] = p.Code
		g, ok := idx[p.Resource]
		if !ok {
			g = len(groups)
			idx[p.Resource] = g
			groups = append(groups, ResourceGroup{Resource: p.Resource})
		}
		groups[g].Actions = append(groups[g].Actions, PermissionDTO{Code: p.Code, Resource: p.Resource, Action: p.Action, Description: p.Description})
	}
	m := &Matrix{Resources: groups, Roles: make([]MatrixRole, len(roles))}
	for i, r := range roles {
		codes := byRole[r.ID]
		if r.IsOwner {
			codes = all
		}
		if codes == nil {
			codes = []string{}
		}
		sort.Strings(codes)
		m.Roles[i] = MatrixRole{ID: r.ID, Name: r.Name, IsOwner: r.IsOwner, Permissions: codes}
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Assignments
// ---------------------------------------------------------------------------

func toSummaries(rs []model.Role) []RoleDTO {
	out := make([]RoleDTO, len(rs))
	for i, r := range rs {
		out[i] = RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, Version: r.Version,
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	}
	return out
}

func (s *RoleService) ensureMember(ctx context.Context, r RoleStore, tenantID, userID uuid.UUID) error {
	_, err := r.GetMembership(ctx, model.GetMembershipParams{TenantID: tenantID, UserID: userID})
	if model.IsNoRows(err) {
		return apperr.NotFound("user")
	}
	return err
}

func (s *RoleService) UserRoles(ctx context.Context, tenantID, userID uuid.UUID) ([]RoleDTO, error) {
	if err := s.ensureMember(ctx, s.repo, tenantID, userID); err != nil {
		if _, ok := apperr.As(err); ok {
			return nil, err
		}
		return nil, apperr.Internal(err)
	}
	rs, err := s.repo.ListUserRoles(ctx, model.ListUserRolesParams{TenantID: tenantID, UserID: userID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return toSummaries(rs), nil
}

// SetUserRoles replaces a member's roles. The caller must hold all permissions
// of every role being added or removed; the last active owner cannot lose
// the Owner role.
func (s *RoleService) SetUserRoles(ctx context.Context, p authz.Principal, userID uuid.UUID, roleIDs []uuid.UUID) ([]RoleDTO, error) {
	roleIDs = uniqueIDs(roleIDs)
	var out []RoleDTO
	err := s.tx.WithTx(ctx, func(r RoleStore) error {
		if err := s.ensureMember(ctx, r, p.TenantID, userID); err != nil {
			return err
		}
		if err := s.ensureRolesInTenant(ctx, r, p.TenantID, roleIDs); err != nil {
			return err
		}
		current, err := r.ListUserRoles(ctx, model.ListUserRolesParams{TenantID: p.TenantID, UserID: userID})
		if err != nil {
			return err
		}
		currentIDs := make([]uuid.UUID, len(current))
		for i, c := range current {
			currentIDs[i] = c.ID
		}
		added, removed := diffIDs(currentIDs, roleIDs)
		if len(added) == 0 && len(removed) == 0 {
			out = toSummaries(current)
			return nil
		}
		if err := s.ensureCanAssign(ctx, r, p, append(append([]uuid.UUID{}, added...), removed...)); err != nil {
			return err
		}
		for _, rid := range removed {
			for _, c := range current {
				if c.ID == rid && c.IsOwner {
					if err := s.ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
						return err
					}
				}
			}
			if _, err := r.RemoveUserRole(ctx, model.RemoveUserRoleParams{TenantID: p.TenantID, UserID: userID, RoleID: rid}); err != nil {
				return err
			}
		}
		if len(added) > 0 {
			if err := r.AddUserRoles(ctx, model.AddUserRolesParams{TenantID: p.TenantID, UserID: userID, RoleIds: added, AssignedBy: roleActorPtr(p)}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionRoleAssignmentChanged,
			TargetType: "user", TargetID: userID.String(),
			Metadata: map[string]any{"added_role_ids": added, "removed_role_ids": removed}}); err != nil {
			return err
		}
		rs, err := r.ListUserRoles(ctx, model.ListUserRolesParams{TenantID: p.TenantID, UserID: userID})
		if err != nil {
			return err
		}
		out = toSummaries(rs)
		return nil
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return out, nil
}

// AssignRole adds one role to a member (idempotent).
func (s *RoleService) AssignRole(ctx context.Context, p authz.Principal, userID, roleID uuid.UUID) ([]RoleDTO, error) {
	current, err := s.UserRoles(ctx, p.TenantID, userID)
	if err != nil {
		return nil, err
	}
	ids := []uuid.UUID{roleID}
	for _, c := range current {
		ids = append(ids, c.ID)
	}
	return s.SetUserRoles(ctx, p, userID, ids)
}

// UnassignRole removes one role from a member.
func (s *RoleService) UnassignRole(ctx context.Context, p authz.Principal, userID, roleID uuid.UUID) ([]RoleDTO, error) {
	current, err := s.UserRoles(ctx, p.TenantID, userID)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	found := false
	for _, c := range current {
		if c.ID == roleID {
			found = true
			continue
		}
		ids = append(ids, c.ID)
	}
	if !found {
		return nil, apperr.NotFound("role assignment")
	}
	return s.SetUserRoles(ctx, p, userID, ids)
}

func (s *RoleService) ensureRolesInTenant(ctx context.Context, r RoleStore, tenantID uuid.UUID, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	n, err := r.CountRolesInTenant(ctx, model.CountRolesInTenantParams{TenantID: tenantID, Ids: ids})
	if err != nil {
		return err
	}
	if int(n) != len(ids) {
		return apperr.Invalid("one or more roles do not exist in this organization")
	}
	return nil
}

// EnsureCanAssignRoles is used by other modules (users, invitations) that hand out roles.
func (s *RoleService) EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error {
	roleIDs = uniqueIDs(roleIDs)
	if err := s.ensureRolesInTenant(ctx, s.repo, p.TenantID, roleIDs); err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	return s.ensureCanAssign(ctx, s.repo, p, roleIDs)
}

func (s *RoleService) ensureCanAssign(ctx context.Context, r RoleStore, p authz.Principal, roleIDs []uuid.UUID) error {
	if len(roleIDs) == 0 {
		return nil
	}
	codes, err := r.ListPermissionCodesForRoles(ctx, model.ListPermissionCodesForRolesParams{TenantID: p.TenantID, RoleIds: roleIDs})
	if err != nil {
		return err
	}
	return authz.EnsureCanGrant(p, codes)
}

func (s *RoleService) ensureNotLastOwner(ctx context.Context, r RoleStore, tenantID, userID uuid.UUID) error {
	n, err := r.CountActiveOwners(ctx, model.CountActiveOwnersParams{TenantID: tenantID, ExcludedUserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return apperr.Conflict(apperr.CodeLastOwner, "the organization must keep at least one active owner")
	}
	return nil
}

func mapRoleErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if model.IsUniqueViolation(err, "roles_tenant_name_key") {
		return apperr.Conflict("ROLE_NAME_TAKEN", "a role with this name already exists")
	}
	return apperr.Internal(err)
}

func roleActorPtr(p authz.Principal) *uuid.UUID {
	if p.Type != authz.ActorUser {
		return nil
	}
	id := p.UserID
	return &id
}

func uniqueIDs(ids []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func diffIDs(old, new []uuid.UUID) (added, removed []uuid.UUID) {
	o, n := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, id := range old {
		o[id] = true
	}
	for _, id := range new {
		n[id] = true
		if !o[id] {
			added = append(added, id)
		}
	}
	for _, id := range old {
		if !n[id] {
			removed = append(removed, id)
		}
	}
	return
}

// RoleStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type RoleStore interface {
	Writer

	ListPermissions(ctx context.Context) ([]model.Permission, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
	CreateRole(ctx context.Context, arg model.CreateRoleParams) (model.Role, error)
	GetRole(ctx context.Context, arg model.GetRoleParams) (model.Role, error)
	GetRoleForUpdate(ctx context.Context, arg model.GetRoleForUpdateParams) (model.Role, error)
	ListRoles(ctx context.Context, arg model.ListRolesParams) ([]model.ListRolesRow, error)
	CountRoles(ctx context.Context, arg model.CountRolesParams) (int64, error)
	CountRoleUsers(ctx context.Context, arg model.CountRoleUsersParams) (int32, error)
	UpdateRole(ctx context.Context, arg model.UpdateRoleParams) (model.Role, error)
	BumpRoleVersion(ctx context.Context, arg model.BumpRoleVersionParams) error
	DeleteRole(ctx context.Context, arg model.DeleteRoleParams) (int64, error)
	CountRolesInTenant(ctx context.Context, arg model.CountRolesInTenantParams) (int32, error)
	ListRolePermissionCodes(ctx context.Context, roleID uuid.UUID) ([]string, error)
	ListTenantRolePermissions(ctx context.Context, tenantID uuid.UUID) ([]model.ListTenantRolePermissionsRow, error)
	ListPermissionCodesForRoles(ctx context.Context, arg model.ListPermissionCodesForRolesParams) ([]string, error)
	DeleteRolePermissions(ctx context.Context, roleID uuid.UUID) error
	AddRolePermissions(ctx context.Context, arg model.AddRolePermissionsParams) error
	ListUserRoles(ctx context.Context, arg model.ListUserRolesParams) ([]model.Role, error)
	AddUserRoles(ctx context.Context, arg model.AddUserRolesParams) error
	RemoveUserRole(ctx context.Context, arg model.RemoveUserRoleParams) (int64, error)
	CountActiveOwners(ctx context.Context, arg model.CountActiveOwnersParams) (int32, error)
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
}

// Compile-time check that model.Queries implements the interface.
var _ RoleStore = (*model.Queries)(nil)
