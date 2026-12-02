// User controller: manages users as seen by a tenant (identity + membership),
// plus platform-level administration of global user accounts.

package controller

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
)

type UserController struct{ svc *UserService }

func NewUserController(svc *UserService) *UserController { return &UserController{svc: svc} }

type userListQuery struct {
	httpx.PageQuery
	Search string `form:"search" binding:"max=100"`
	Status string `form:"status" binding:"omitempty,oneof=active disabled"`
	RoleID string `form:"role_id" binding:"omitempty,uuid"`
	Sort   string `form:"sort" binding:"omitempty,oneof=email -email name -name created_at -created_at"`
}

func (q userListQuery) filter() UserListFilter {
	f := UserListFilter{Search: q.Search, Status: q.Status, Sort: q.Sort, Page: q.PageQuery.Normalize()}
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
// @Security     ApiKeyAuth
// @Param        search  query string false "E-mail or name contains"
// @Param        status  query string false "active | disabled"
// @Param        role_id query string false "Only users with this role"
// @Param        sort    query string false "email | -email | name | -name | created_at | -created_at"
// @Param        page    query int    false "Page (default 1)"
// @Param        limit   query int    false "Page size (1-100, default 20)"
// @Success      200 {object} httpx.PageResponse[controller.UserDTO]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Router       /users [get]
func (h *UserController) List(c *gin.Context) {
	var q userListQuery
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
// @Description  Returns an ETag for optimistic locking. Users of other organizations return 404.
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[controller.UserDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id} [get]
func (h *UserController) Get(c *gin.Context) {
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
	httpx.SetETag(c, res.Version)
	httpx.OK(c, res)
}

type CreateUserRequest struct {
	Email    string      `json:"email" binding:"required,email,max=320" example:"new.user@neosofttech.test"`
	FullName string      `json:"full_name" binding:"required,min=1,max=200" example:"New User"`
	Password string      `json:"password" binding:"required,max=128" example:"Str0ng!Passw0rd"`
	RoleIDs  []uuid.UUID `json:"role_ids" binding:"max=50" swaggertype:"array,string"`
}

// Create godoc
// @Summary      Create a user
// @Description  Creates a new account with an initial password in this organization. For people who already have an account (e.g. in another organization) use POST /invitations.
// @Tags         Users
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
// @Param        body body CreateUserRequest true "User"
// @Success      201 {object} httpx.DataResponse[controller.UserDTO]
// @Failure      400 {object} httpx.ErrorBody "VALIDATION_ERROR or WEAK_PASSWORD"
// @Failure      403 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "EMAIL_TAKEN"
// @Router       /users [post]
func (h *UserController) Create(c *gin.Context) {
	var req CreateUserRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateUserInput{Email: req.Email, FullName: req.FullName, Password: req.Password, RoleIDs: req.RoleIDs})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, res.Version)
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
// @Security     ApiKeyAuth
// @Param        id       path   string true  "User id"
// @Param        If-Match header string false "ETag from GET (optimistic locking)"
// @Param        body     body   UpdateUserRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[controller.UserDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /users/{id} [patch]
func (h *UserController) Update(c *gin.Context) {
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
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.Update(c.Request.Context(), authz.MustPrincipal(c), id, UpdateUserInput{FullName: req.FullName, Status: req.Status, IfMatch: ifMatch})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, res.Version)
	httpx.OK(c, res)
}

// Delete godoc
// @Summary      Remove a user from the organization (soft delete)
// @Description  The membership is soft-deleted, roles removed and sessions revoked. The person's account and other memberships are unaffected; they can be re-invited later.
// @Tags         Users
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "User id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "LAST_OWNER"
// @Router       /users/{id} [delete]
func (h *UserController) Delete(c *gin.Context) {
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

// Export godoc
// @Summary      Export users as CSV
// @Description  Same filters as GET /users; streams every match.
// @Tags         Users
// @Produce      text/csv
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        search query string false "E-mail or name contains"
// @Param        status query string false "active | disabled"
// @Param        role_id query string false "Role id"
// @Success      200 {string} string "CSV file"
// @Router       /users/export [get]
func (h *UserController) Export(c *gin.Context) {
	var q userListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="users-%s.csv"`, time.Now().UTC().Format("20060102-150405")))
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"id", "email", "full_name", "status", "roles", "mfa_enabled", "last_login_at", "joined_at"})
	err := h.svc.ExportAll(c.Request.Context(), authz.MustPrincipal(c).TenantID, q.filter(), func(items []UserDTO) error {
		for _, u := range items {
			names := make([]string, len(u.Roles))
			for i, r := range u.Roles {
				names[i] = r.Name
			}
			last := ""
			if u.LastLoginAt != nil {
				last = u.LastLoginAt.UTC().Format(time.RFC3339)
			}
			if err := w.Write([]string{u.ID.String(), SafeCSV(u.Email), SafeCSV(u.FullName), u.Status, SafeCSV(strings.Join(names, ";")), fmt.Sprint(u.MFAEnabled), last, u.JoinedAt.UTC().Format(time.RFC3339)}); err != nil {
				return err
			}
		}
		w.Flush()
		return w.Error()
	})
	if err != nil {
		_ = c.Error(err)
	}
	w.Flush()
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
// @Success      200 {object} httpx.PageResponse[controller.AccountDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /platform/users [get]
func (h *UserController) PlatformList(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.AccountDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/users/{id} [get]
func (h *UserController) PlatformGet(c *gin.Context) {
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
	httpx.SetETag(c, res.Version)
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
// @Param        If-Match header string false "ETag"
// @Param        body     body   PlatformUpdateUserRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[controller.AccountDTO]
// @Failure      409 {object} httpx.ErrorBody "EMAIL_TAKEN"
// @Router       /platform/users/{id} [patch]
func (h *UserController) PlatformUpdate(c *gin.Context) {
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
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.PlatformUpdate(c.Request.Context(), authz.MustPrincipal(c), id, PlatformUpdateInput{Email: req.Email, FullName: req.FullName, Status: req.Status, IfMatch: ifMatch})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, res.Version)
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
func (h *UserController) PlatformSetPassword(c *gin.Context) {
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

// PlatformUnlock godoc
// @Summary      Unlock an account (super-admin)
// @Tags         Platform
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      204
// @Router       /platform/users/{id}/unlock [post]
func (h *UserController) PlatformUnlock(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.PlatformUnlock(c.Request.Context(), id); err != nil {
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
func (h *UserController) PlatformDelete(c *gin.Context) {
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

// UserRoleGuard checks that the caller may hand out the given roles.
type UserRoleGuard interface {
	EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error
}

// UserAuthzCache invalidates cached authorization state.
type UserAuthzCache interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
}

type UserService struct {
	repo   UserStore
	tx     model.Tx[UserStore]
	hasher *security.Hasher
	roles  UserRoleGuard
	cache  UserAuthzCache
	audit  *Recorder
}

func NewUserService(repo UserStore, tx model.Tx[UserStore], hasher *security.Hasher, roles UserRoleGuard, cache UserAuthzCache, rec *Recorder) *UserService {
	return &UserService{repo: repo, tx: tx, hasher: hasher, roles: roles, cache: cache, audit: rec}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type UserRole struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name" example:"Manager"`
	IsOwner bool      `json:"is_owner"`
}

// UserDTO is a user as seen inside one organization.
type UserDTO struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email" example:"ravi@example.com"`
	FullName    string     `json:"full_name" example:"Ravi Kumar"`
	Status      string     `json:"status" example:"active"`
	MFAEnabled  bool       `json:"mfa_enabled"`
	Locked      bool       `json:"locked"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	JoinedAt    time.Time  `json:"joined_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Roles       []UserRole `json:"roles"`
	Version     string     `json:"version" example:"v3.1"`
}

func fromRow(id uuid.UUID, email, name string, mfa bool, last, locked *time.Time, uv int32, status string, mv int32, joined, updated time.Time) UserDTO {
	return UserDTO{ID: id, Email: email, FullName: name, Status: status, MFAEnabled: mfa,
		Locked: locked != nil && locked.After(time.Now()), LastLoginAt: last, JoinedAt: joined, UpdatedAt: updated,
		Roles: []UserRole{}, Version: httpx.VersionTag(uv, mv)}
}

// ---------------------------------------------------------------------------
// Tenant-scoped operations
// ---------------------------------------------------------------------------

type UserListFilter struct {
	Search string
	Status string
	RoleID *uuid.UUID
	Sort   string
	Page   httpx.PageQuery
}

func (s *UserService) List(ctx context.Context, tenantID uuid.UUID, f UserListFilter) ([]UserDTO, int64, error) {
	search := httpx.LikeEscape(f.Search)
	status := httpx.OptString(f.Status)
	rows, err := s.repo.ListTenantUsers(ctx, model.ListTenantUsersParams{
		TenantID: tenantID, Status: status, Search: search, RoleID: f.RoleID, Sort: f.Sort,
		Lim: f.Page.Lim(), Off: f.Page.Offset(),
	})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountTenantUsers(ctx, model.CountTenantUsersParams{TenantID: tenantID, Status: status, Search: search, RoleID: f.RoleID})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]UserDTO, len(rows))
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		out[i] = fromRow(r.ID, r.Email, r.FullName, r.MfaEnabled, r.LastLoginAt, r.LockedUntil, r.UserVersion, r.Status, r.MembershipVersion, r.JoinedAt, r.UpdatedAt)
		ids[i] = r.ID
	}
	if err := s.attachRoles(ctx, s.repo, tenantID, out, ids); err != nil {
		return nil, 0, apperr.Internal(err)
	}
	return out, total, nil
}

// attachRoles loads roles for a page of users in ONE query (no N+1).
func (s *UserService) attachRoles(ctx context.Context, r UserStore, tenantID uuid.UUID, users []UserDTO, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := r.ListRolesForUsers(ctx, model.ListRolesForUsersParams{TenantID: tenantID, UserIds: ids})
	if err != nil {
		return err
	}
	pos := make(map[uuid.UUID]int, len(users))
	for i, u := range users {
		pos[u.ID] = i
	}
	for _, row := range rows {
		if i, ok := pos[row.UserID]; ok {
			users[i].Roles = append(users[i].Roles, UserRole{ID: row.ID, Name: row.Name, IsOwner: row.IsOwner})
		}
	}
	return nil
}

func (s *UserService) Get(ctx context.Context, tenantID, userID uuid.UUID) (*UserDTO, error) {
	return s.get(ctx, s.repo, tenantID, userID)
}

func (s *UserService) get(ctx context.Context, r UserStore, tenantID, userID uuid.UUID) (*UserDTO, error) {
	row, err := r.GetTenantUser(ctx, model.GetTenantUserParams{TenantID: tenantID, UserID: userID})
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("user") // also for users of other tenants
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	u := fromRow(row.ID, row.Email, row.FullName, row.MfaEnabled, row.LastLoginAt, row.LockedUntil, row.UserVersion, row.Status, row.MembershipVersion, row.JoinedAt, row.UpdatedAt)
	out := []UserDTO{u}
	if err := s.attachRoles(ctx, r, tenantID, out, []uuid.UUID{userID}); err != nil {
		return nil, apperr.Internal(err)
	}
	return &out[0], nil
}

type CreateUserInput struct {
	Email    string
	FullName string
	Password string
	RoleIDs  []uuid.UUID
}

// Create registers a brand-new account directly in the caller's tenant.
// Existing accounts (other tenants) must be invited instead, so nobody is
// added to an organization without their consent.
func (s *UserService) Create(ctx context.Context, p authz.Principal, in CreateUserInput) (*UserDTO, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if err := s.roles.EnsureCanAssignRoles(ctx, p, in.RoleIDs); err != nil {
		return nil, err
	}
	t, err := s.repo.GetTenantByID(ctx, p.TenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	policy := security.BasePolicy.Merge(TenantPolicy(t))
	if problems := policy.Validate(in.Password); len(problems) > 0 {
		return nil, weakPassword(problems)
	}
	if _, err := s.repo.GetUserByEmail(ctx, email); err == nil {
		return nil, apperr.Conflict("EMAIL_TAKEN", "an account with this e-mail already exists; invite the person instead (POST /invitations)")
	} else if !model.IsNoRows(err) {
		return nil, apperr.Internal(err)
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var out *UserDTO
	err = s.tx.WithTx(ctx, func(r UserStore) error {
		u, err := r.CreateUser(ctx, model.CreateUserParams{Email: email, FullName: strings.TrimSpace(in.FullName), PasswordHash: hash})
		if err != nil {
			return err
		}
		if _, err := r.UpsertMembership(ctx, model.UpsertMembershipParams{TenantID: p.TenantID, UserID: u.ID, CreatedBy: userActorPtr(p)}); err != nil {
			return err
		}
		if len(in.RoleIDs) > 0 {
			if err := r.AddUserRoles(ctx, model.AddUserRolesParams{TenantID: p.TenantID, UserID: u.ID, RoleIds: in.RoleIDs, AssignedBy: userActorPtr(p)}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionUserCreated,
			TargetType: "user", TargetID: u.ID.String(),
			Metadata: map[string]any{"email": u.Email, "full_name": u.FullName, "role_ids": in.RoleIDs}}); err != nil {
			return err
		}
		out, err = s.get(ctx, r, p.TenantID, u.ID)
		return err
	})
	if err != nil {
		return nil, userMapErr(err)
	}
	return out, nil
}

type UpdateUserInput struct {
	FullName *string
	Status   *string
	IfMatch  string
}

// Update changes a member's name and/or status in this tenant. E-mail and
// password are deliberately not editable here because the account is shared
// with other tenants; only the user or a platform admin can change them.
func (s *UserService) Update(ctx context.Context, p authz.Principal, userID uuid.UUID, in UpdateUserInput) (*UserDTO, error) {
	var out *UserDTO
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r UserStore) error {
		m, err := r.GetMembershipForUpdate(ctx, model.GetMembershipForUpdateParams{TenantID: p.TenantID, UserID: userID})
		if model.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		u, err := r.GetUserByIDForUpdate(ctx, userID)
		if model.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(u.Version, m.Version) {
			return apperr.VersionMismatch()
		}
		changes := map[string]any{}
		if in.FullName != nil && strings.TrimSpace(*in.FullName) != u.FullName {
			name := strings.TrimSpace(*in.FullName)
			if _, err := r.UpdateUserProfile(ctx, model.UpdateUserProfileParams{ID: userID, FullName: name}); err != nil {
				return err
			}
			changes["full_name"] = map[string]string{"from": u.FullName, "to": name}
		}
		if in.Status != nil && *in.Status != m.Status {
			if *in.Status == "disabled" {
				if p.IsUser() && userID == p.UserID {
					return apperr.Conflict(apperr.CodeConflict, "you cannot disable yourself")
				}
				if err := ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
					return err
				}
				reason := "user_disabled"
				revoked, err = r.RevokeTenantUserSessions(ctx, model.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
				if err != nil {
					return err
				}
			}
			if _, err := r.UpdateMembershipStatus(ctx, model.UpdateMembershipStatusParams{TenantID: p.TenantID, UserID: userID, Status: *in.Status}); err != nil {
				return err
			}
			changes["status"] = map[string]string{"from": m.Status, "to": *in.Status}
		}
		if len(changes) > 0 {
			if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionUserUpdated,
				TargetType: "user", TargetID: userID.String(), Metadata: map[string]any{"changes": changes}}); err != nil {
				return err
			}
		}
		out, err = s.get(ctx, r, p.TenantID, userID)
		return err
	})
	if err != nil {
		return nil, userMapErr(err)
	}
	if in.Status != nil {
		s.cache.Invalidate(ctx, p.TenantID)
		s.cache.MarkSessionsRevoked(ctx, revoked...)
	}
	return out, nil
}

// Delete soft-deletes the membership: the person loses access to THIS tenant
// (roles removed, sessions revoked) but keeps their account and other
// memberships. History is preserved in the audit log.
func (s *UserService) Delete(ctx context.Context, p authz.Principal, userID uuid.UUID) error {
	if p.IsUser() && userID == p.UserID {
		return apperr.Conflict(apperr.CodeConflict, "you cannot remove yourself")
	}
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r UserStore) error {
		m, err := r.GetMembershipForUpdate(ctx, model.GetMembershipForUpdateParams{TenantID: p.TenantID, UserID: userID})
		if model.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		if err := ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
			return err
		}
		if err := r.DeleteUserRoles(ctx, model.DeleteUserRolesParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			return err
		}
		if _, err := r.SoftDeleteMembership(ctx, model.SoftDeleteMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			return err
		}
		reason := "removed_from_tenant"
		revoked, err = r.RevokeTenantUserSessions(ctx, model.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionUserDeleted,
			TargetType: "user", TargetID: userID.String(),
			Metadata: map[string]any{"previous_status": m.Status, "sessions_revoked": len(revoked)}})
	})
	if err != nil {
		return userMapErr(err)
	}
	s.cache.Invalidate(ctx, p.TenantID)
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return nil
}

// ExportAll streams every matching user page by page (for CSV export).
func (s *UserService) ExportAll(ctx context.Context, tenantID uuid.UUID, f UserListFilter, emit func([]UserDTO) error) error {
	f.Page = httpx.PageQuery{Page: 1, Limit: 500}
	for {
		items, _, err := s.List(ctx, tenantID, f)
		if err != nil {
			return err
		}
		if err := emit(items); err != nil {
			return err
		}
		if len(items) < f.Page.Limit {
			return nil
		}
		f.Page.Page++
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// ownerChecker is satisfied by every store that can count owners.
type ownerChecker interface {
	IsOwner(ctx context.Context, arg model.IsOwnerParams) (bool, error)
	CountActiveOwners(ctx context.Context, arg model.CountActiveOwnersParams) (int32, error)
}

func ensureNotLastOwner(ctx context.Context, r ownerChecker, tenantID, userID uuid.UUID) error {
	owner, err := r.IsOwner(ctx, model.IsOwnerParams{TenantID: tenantID, UserID: userID})
	if err != nil || !owner {
		return err
	}
	n, err := r.CountActiveOwners(ctx, model.CountActiveOwnersParams{TenantID: tenantID, ExcludedUserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return apperr.Conflict(apperr.CodeLastOwner, "the organization must keep at least one active owner")
	}
	return nil
}

// TenantPolicy converts a tenant's settings to a password policy.
func TenantPolicy(t model.Tenant) security.PasswordPolicy {
	return security.PasswordPolicy{MinLength: int(t.PasswordMinLength), RequireUpper: t.PasswordRequireUpper,
		RequireLower: t.PasswordRequireLower, RequireNumber: t.PasswordRequireNumber, RequireSymbol: t.PasswordRequireSymbol}
}

func weakPassword(problems []string) error {
	return &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
		Message: "password does not meet the organization's password policy", Details: map[string]any{"password": problems}}
}

func userMapErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if model.IsUniqueViolation(err, "users_email_active_key") {
		return apperr.Conflict("EMAIL_TAKEN", "an account with this e-mail already exists")
	}
	return apperr.Internal(err)
}

func userActorPtr(p authz.Principal) *uuid.UUID {
	if p.Type != authz.ActorUser {
		return nil
	}
	id := p.UserID
	return &id
}

// UserStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type UserStore interface {
	Writer

	GetUserByID(ctx context.Context, id uuid.UUID) (model.User, error)
	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (model.User, error)
	CreateUser(ctx context.Context, arg model.CreateUserParams) (model.User, error)
	UpdateUserProfile(ctx context.Context, arg model.UpdateUserProfileParams) (model.User, error)
	UpdateUserByPlatform(ctx context.Context, arg model.UpdateUserByPlatformParams) (model.User, error)
	UpdateUserPassword(ctx context.Context, arg model.UpdateUserPasswordParams) error
	UnlockUser(ctx context.Context, id uuid.UUID) error
	SoftDeleteUser(ctx context.Context, id uuid.UUID) error
	ListPlatformUsers(ctx context.Context, arg model.ListPlatformUsersParams) ([]model.User, error)
	CountPlatformUsers(ctx context.Context, search *string) (int64, error)
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (model.GetStrictestPasswordPolicyRow, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	UpsertMembership(ctx context.Context, arg model.UpsertMembershipParams) (model.TenantMembership, error)
	GetMembershipForUpdate(ctx context.Context, arg model.GetMembershipForUpdateParams) (model.TenantMembership, error)
	UpdateMembershipStatus(ctx context.Context, arg model.UpdateMembershipStatusParams) (model.TenantMembership, error)
	SoftDeleteMembership(ctx context.Context, arg model.SoftDeleteMembershipParams) (int64, error)
	GetTenantUser(ctx context.Context, arg model.GetTenantUserParams) (model.GetTenantUserRow, error)
	ListTenantUsers(ctx context.Context, arg model.ListTenantUsersParams) ([]model.ListTenantUsersRow, error)
	CountTenantUsers(ctx context.Context, arg model.CountTenantUsersParams) (int64, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]model.ListUserTenantsRow, error)

	ListRolesForUsers(ctx context.Context, arg model.ListRolesForUsersParams) ([]model.ListRolesForUsersRow, error)
	AddUserRoles(ctx context.Context, arg model.AddUserRolesParams) error
	DeleteUserRoles(ctx context.Context, arg model.DeleteUserRolesParams) error
	IsOwner(ctx context.Context, arg model.IsOwnerParams) (bool, error)
	CountActiveOwners(ctx context.Context, arg model.CountActiveOwnersParams) (int32, error)

	RevokeTenantUserSessions(ctx context.Context, arg model.RevokeTenantUserSessionsParams) ([]uuid.UUID, error)
	RevokeUserSessions(ctx context.Context, arg model.RevokeUserSessionsParams) ([]uuid.UUID, error)
}

// Compile-time check that model.Queries implements the interface.
var _ UserStore = (*model.Queries)(nil)
