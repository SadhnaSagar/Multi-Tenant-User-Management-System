// Tenant controller: manages organizations: platform-level administration
// (create with owner, rename, suspend/activate) and each organization's
// own profile.

package controller

import (
	"context"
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

type TenantController struct{ svc *TenantService }

func NewTenantController(svc *TenantService) *TenantController { return &TenantController{svc: svc} }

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
// @Success      201 {object} httpx.DataResponse[controller.CreateResult]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      403 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody "TENANT_CODE_TAKEN"
// @Router       /platform/tenants [post]
func (h *TenantController) Create(c *gin.Context) {
	var req CreateTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateTenantInput{Name: req.Name, Code: req.Code,
		Owner: OwnerInput{Email: req.Owner.Email, FullName: req.Owner.FullName, Password: req.Owner.Password}})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

type tenantListQuery struct {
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
// @Success      200 {object} httpx.PageResponse[controller.TenantDTO]
// @Router       /platform/tenants [get]
func (h *TenantController) List(c *gin.Context) {
	var q tenantListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	page := q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), TenantListFilter{Status: q.Status, Search: q.Search, Page: page})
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
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/tenants/{id} [get]
func (h *TenantController) Get(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Router       /platform/tenants/{id} [patch]
func (h *TenantController) PlatformUpdate(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /platform/tenants/{id}/status [put]
func (h *TenantController) SetStatus(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Router       /tenant [get]
func (h *TenantController) Current(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Router       /tenant [patch]
func (h *TenantController) UpdateCurrent(c *gin.Context) {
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

type TenantAuthzCache interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
}

type TenantService struct {
	repo   TenantStore
	tx     model.Tx[TenantStore]
	hasher *security.Hasher
	cache  TenantAuthzCache
	audit  *Recorder
}

func NewTenantService(repo TenantStore, tx model.Tx[TenantStore], hasher *security.Hasher, cache TenantAuthzCache, rec *Recorder) *TenantService {
	return &TenantService{repo: repo, tx: tx, hasher: hasher, cache: cache, audit: rec}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type TenantDTO struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name" example:"NeoSoft Technologies"`
	Code      string    `json:"code" example:"neosofttech"`
	Status    string    `json:"status" example:"active"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toDTO(t model.Tenant) TenantDTO {
	return TenantDTO{ID: t.ID, Name: t.Name, Code: t.Code, Status: t.Status, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt}
}

// ---------------------------------------------------------------------------
// Platform administration
// ---------------------------------------------------------------------------

type OwnerInput struct {
	Email    string
	FullName string
	Password string // required unless the person already has an account
}

type CreateTenantInput struct {
	Name  string
	Code  string
	Owner OwnerInput
}

type CreateResult struct {
	Tenant      TenantDTO  `json:"tenant"`
	OwnerUserID *uuid.UUID `json:"owner_user_id,omitempty"`
	// How the owner was set up: "existing_account", "created" or "invited".
	OwnerSetup          string `json:"owner_setup" example:"invited"`
	InvitationEmailSent *bool  `json:"invitation_email_sent,omitempty"`
}

// Create provisions an organization with its protected Owner role and first
// owner, atomically. The owner is an existing account (added directly) or a
// new account created with the given password.
func (s *TenantService) Create(ctx context.Context, p authz.Principal, in CreateTenantInput) (*CreateResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Owner.Email))
	code := strings.ToLower(strings.TrimSpace(in.Code))

	existing, uerr := s.repo.GetUserByEmail(ctx, email)
	exists := uerr == nil
	if uerr != nil && !model.IsNoRows(uerr) {
		return nil, apperr.Internal(uerr)
	}
	var hash string
	if !exists {
		if in.Owner.Password == "" {
			return nil, apperr.Invalid("owner.password is required when the owner has no account yet").
				WithDetails([]map[string]string{{"field": "owner.password", "rule": "required", "message": "is required for a new account"}})
		}
		if problems := security.BasePolicy.Validate(in.Owner.Password); len(problems) > 0 {
			return nil, &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
				Message: "owner password does not meet the password policy", Details: map[string]any{"password": problems}}
		}
		var err error
		if hash, err = s.hasher.Hash(in.Owner.Password); err != nil {
			return nil, apperr.Internal(err)
		}
	}

	res := &CreateResult{}
	err := s.tx.WithTx(ctx, func(r TenantStore) error {
		t, err := r.CreateTenant(ctx, model.CreateTenantParams{Name: strings.TrimSpace(in.Name), Code: code})
		if err != nil {
			return err
		}
		owner, err := r.CreateRole(ctx, model.CreateRoleParams{TenantID: t.ID, Name: "Owner",
			Description: "Full access. Protected: cannot be deleted or restricted.", IsOwner: true})
		if err != nil {
			return err
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &t.ID, Action: ActionTenantCreated, TargetType: "tenant",
			TargetID: t.ID.String(), Metadata: map[string]any{"name": t.Name, "code": t.Code, "owner_email": email}}); err != nil {
			return err
		}
		res.Tenant = toDTO(t)

		var ownerID uuid.UUID
		switch {
		case exists:
			ownerID, res.OwnerSetup = existing.ID, "existing_account"
		default:
			name := strings.TrimSpace(in.Owner.FullName)
			if name == "" {
				name = email
			}
			u, err := r.CreateUser(ctx, model.CreateUserParams{Email: email, FullName: name, PasswordHash: hash})
			if err != nil {
				return err
			}
			ownerID, res.OwnerSetup = u.ID, "created"
			if err := s.audit.Record(ctx, r, Entry{TenantID: &t.ID, Action: ActionUserCreated, TargetType: "user",
				TargetID: u.ID.String(), Metadata: map[string]any{"email": email, "as_owner": true}}); err != nil {
				return err
			}
		}
		if _, err := r.UpsertMembership(ctx, model.UpsertMembershipParams{TenantID: t.ID, UserID: ownerID, CreatedBy: &p.UserID}); err != nil {
			return err
		}
		if err := r.AddUserRoles(ctx, model.AddUserRolesParams{TenantID: t.ID, UserID: ownerID, RoleIds: []uuid.UUID{owner.ID}, AssignedBy: &p.UserID}); err != nil {
			return err
		}
		res.OwnerUserID = &ownerID
		return s.audit.Record(ctx, r, Entry{TenantID: &t.ID, Action: ActionRoleAssignmentChanged, TargetType: "user",
			TargetID: ownerID.String(), Metadata: map[string]any{"added_role_ids": []uuid.UUID{owner.ID}, "reason": "initial_owner"}})
	})
	if err != nil {
		return nil, tenantMapErr(err)
	}
	return res, nil
}

type TenantListFilter struct {
	Status string
	Search string
	Page   httpx.PageQuery
}

func (s *TenantService) List(ctx context.Context, f TenantListFilter) ([]TenantDTO, int64, error) {
	st, q := httpx.OptString(f.Status), httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListTenants(ctx, model.ListTenantsParams{Status: st, Search: q, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountTenants(ctx, model.CountTenantsParams{Status: st, Search: q})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]TenantDTO, len(rows))
	for i, t := range rows {
		out[i] = toDTO(t)
	}
	return out, total, nil
}

func (s *TenantService) Get(ctx context.Context, id uuid.UUID) (*TenantDTO, error) {
	t, err := s.repo.GetTenantByID(ctx, id)
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("organization")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	d := toDTO(t)
	return &d, nil
}

// SetStatus suspends or re-activates an organization. Suspension revokes
// every session and blocks all tokens and API keys of the tenant immediately.
func (s *TenantService) SetStatus(ctx context.Context, id uuid.UUID, status string) (*TenantDTO, error) {
	var out TenantDTO
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r TenantStore) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if model.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		if t.Status == status {
			out = toDTO(t)
			return nil
		}
		updated, err := r.UpdateTenantStatus(ctx, model.UpdateTenantStatusParams{ID: id, Status: status})
		if err != nil {
			return err
		}
		action := ActionTenantActivated
		if status == "suspended" {
			action = ActionTenantSuspended
			reason := "tenant_suspended"
			if revoked, err = r.RevokeTenantSessions(ctx, model.RevokeTenantSessionsParams{TenantID: &id, Reason: &reason}); err != nil {
				return err
			}
		}
		out = toDTO(updated)
		return s.audit.Record(ctx, r, Entry{TenantID: &id, Action: action, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"sessions_revoked": len(revoked)}})
	})
	if err != nil {
		return nil, tenantMapErr(err)
	}
	s.cache.Invalidate(ctx, id)
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return &out, nil
}

// ---------------------------------------------------------------------------
// Updates (platform: name; tenant: name + security settings)
// ---------------------------------------------------------------------------

// Rename changes an organization's display name.
func (s *TenantService) Rename(ctx context.Context, id uuid.UUID, name string, platform bool) (*TenantDTO, error) {
	var out TenantDTO
	err := s.tx.WithTx(ctx, func(r TenantStore) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if model.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		name = strings.TrimSpace(name)
		if name == t.Name {
			out = toDTO(t)
			return nil
		}
		updated, err := r.UpdateTenantName(ctx, model.UpdateTenantNameParams{ID: id, Name: name})
		if err != nil {
			return err
		}
		out = toDTO(updated)
		return s.audit.Record(ctx, r, Entry{TenantID: &id, Action: ActionTenantUpdated, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"platform": platform, "changes": map[string]any{"name": map[string]string{"from": t.Name, "to": name}}}})
	})
	if err != nil {
		return nil, tenantMapErr(err)
	}
	return &out, nil
}

func tenantMapErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if model.IsUniqueViolation(err, "tenants_code_key") {
		return apperr.Conflict("TENANT_CODE_TAKEN", "an organization with this code already exists")
	}
	return apperr.Internal(err)
}

// TenantStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type TenantStore interface {
	Writer

	CreateTenant(ctx context.Context, arg model.CreateTenantParams) (model.Tenant, error)
	GetTenantByID(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	GetTenantByIDForUpdate(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	ListTenants(ctx context.Context, arg model.ListTenantsParams) ([]model.Tenant, error)
	CountTenants(ctx context.Context, arg model.CountTenantsParams) (int64, error)
	UpdateTenantName(ctx context.Context, arg model.UpdateTenantNameParams) (model.Tenant, error)
	UpdateTenantStatus(ctx context.Context, arg model.UpdateTenantStatusParams) (model.Tenant, error)
	RevokeTenantSessions(ctx context.Context, arg model.RevokeTenantSessionsParams) ([]uuid.UUID, error)

	CreateRole(ctx context.Context, arg model.CreateRoleParams) (model.Role, error)
	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	CreateUser(ctx context.Context, arg model.CreateUserParams) (model.User, error)
	UpsertMembership(ctx context.Context, arg model.UpsertMembershipParams) (model.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg model.AddUserRolesParams) error
}

// Compile-time check that model.Queries implements the interface.
var _ TenantStore = (*model.Queries)(nil)
