// Tenant controller: manages organizations: platform-level administration
// (create with owner, suspend/activate) and each organization's own
// settings and dashboard statistics.

package controller

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/mailer"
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
	Password string `json:"password" binding:"max=128" example:""`
}

type CreateTenantRequest struct {
	Name  string       `json:"name" binding:"required,min=2,max=200" example:"Initech"`
	Code  string       `json:"code" binding:"required,slug" example:"initech"`
	Owner OwnerRequest `json:"owner" binding:"required"`
}

// Create godoc
// @Summary      Create an organization with its first owner (super-admin)
// @Description  Creates the organization, its protected Owner role and the first owner in one transaction. Owner: existing account → added directly; otherwise with password → account created; without password → invitation e-mailed.
// @Tags         Platform
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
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
	httpx.SetETag(c, httpx.VersionTag(res.Version))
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
// @Param        If-Match header string false "ETag"
// @Param        body     body   PlatformUpdateTenantRequest true "Fields"
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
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
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.Update(c.Request.Context(), id, UpdateTenantInput{Name: req.Name, IfMatch: ifMatch}, true)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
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
// @Summary      Current organization and its settings
// @Tags         Organization
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Router       /tenant [get]
func (h *TenantController) Current(c *gin.Context) {
	res, err := h.svc.Get(c.Request.Context(), authz.MustPrincipal(c).TenantID)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.OK(c, res)
}

type UpdateTenantRequest struct {
	Name                  *string `json:"name" binding:"omitempty,min=2,max=200" example:"NeoSoft Technologies Ltd"`
	PasswordMinLength     *int32  `json:"password_min_length" binding:"omitempty,gte=8,lte=128" example:"12"`
	PasswordRequireUpper  *bool   `json:"password_require_upper"`
	PasswordRequireLower  *bool   `json:"password_require_lower"`
	PasswordRequireNumber *bool   `json:"password_require_number"`
	PasswordRequireSymbol *bool   `json:"password_require_symbol" example:"true"`
	RequireMFA            *bool   `json:"require_mfa" example:"true"`
}

// UpdateCurrent godoc
// @Summary      Update organization name and security settings
// @Description  Password policy and 2FA enforcement. When require_mfa is turned on, members without 2FA must enrol before using the API (403 MFA_SETUP_REQUIRED).
// @Tags         Organization
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        If-Match header string false "ETag from GET /tenant"
// @Param        body     body   UpdateTenantRequest true "Fields to change"
// @Success      200 {object} httpx.DataResponse[controller.TenantDTO]
// @Failure      412 {object} httpx.ErrorBody "VERSION_MISMATCH"
// @Router       /tenant [patch]
func (h *TenantController) UpdateCurrent(c *gin.Context) {
	var req UpdateTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	ifMatch, _ := httpx.IfMatch(c)
	res, err := h.svc.Update(c.Request.Context(), authz.MustPrincipal(c).TenantID, UpdateTenantInput{
		Name: req.Name, PasswordMinLength: req.PasswordMinLength, PasswordRequireUpper: req.PasswordRequireUpper,
		PasswordRequireLower: req.PasswordRequireLower, PasswordRequireNumber: req.PasswordRequireNumber,
		PasswordRequireSymbol: req.PasswordRequireSymbol, RequireMFA: req.RequireMFA, IfMatch: ifMatch,
	}, false)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.SetETag(c, httpx.VersionTag(res.Version))
	httpx.OK(c, res)
}

// Stats godoc
// @Summary      Organization dashboard statistics
// @Description  User counts by status, 2FA adoption, locked accounts, active sessions, pending invitations, API keys and daily logins (succeeded/failed) for the last 30 days.
// @Tags         Organization
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Success      200 {object} httpx.DataResponse[controller.Stats]
// @Router       /tenant/stats [get]
func (h *TenantController) Stats(c *gin.Context) {
	res, err := h.svc.Stats(c.Request.Context(), authz.MustPrincipal(c).TenantID)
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

type TenantOptions struct {
	InvitationTTL time.Duration
	AppBaseURL    string
}

type TenantService struct {
	repo   TenantStore
	tx     model.Tx[TenantStore]
	hasher *security.Hasher
	cache  TenantAuthzCache
	mail   mailer.Sender
	audit  *Recorder
	log    *slog.Logger
	opts   TenantOptions
}

func NewTenantService(repo TenantStore, tx model.Tx[TenantStore], hasher *security.Hasher, cache TenantAuthzCache, mail mailer.Sender,
	rec *Recorder, log *slog.Logger, opts TenantOptions) *TenantService {
	return &TenantService{repo: repo, tx: tx, hasher: hasher, cache: cache, mail: mail, audit: rec, log: log, opts: opts}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type Settings struct {
	PasswordMinLength     int32 `json:"password_min_length" example:"10"`
	PasswordRequireUpper  bool  `json:"password_require_upper" example:"true"`
	PasswordRequireLower  bool  `json:"password_require_lower" example:"true"`
	PasswordRequireNumber bool  `json:"password_require_number" example:"true"`
	PasswordRequireSymbol bool  `json:"password_require_symbol" example:"false"`
	RequireMFA            bool  `json:"require_mfa" example:"false"`
}

type TenantDTO struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name" example:"NeoSoft Technologies"`
	Code      string    `json:"code" example:"neosofttech"`
	Status    string    `json:"status" example:"active"`
	Settings  Settings  `json:"settings"`
	Version   int32     `json:"version" example:"2"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func tenantToDTO(t model.Tenant) TenantDTO {
	return TenantDTO{ID: t.ID, Name: t.Name, Code: t.Code, Status: t.Status, Version: t.Version,
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Settings: Settings{
			PasswordMinLength: t.PasswordMinLength, PasswordRequireUpper: t.PasswordRequireUpper,
			PasswordRequireLower: t.PasswordRequireLower, PasswordRequireNumber: t.PasswordRequireNumber,
			PasswordRequireSymbol: t.PasswordRequireSymbol, RequireMFA: t.RequireMfa}}
}

// ---------------------------------------------------------------------------
// Platform administration
// ---------------------------------------------------------------------------

type OwnerInput struct {
	Email    string
	FullName string
	Password string // optional: if empty (and the person has no account) an invitation is e-mailed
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
// owner, atomically. The owner is (a) an existing account added directly,
// (b) a new account with the given password, or (c) invited by e-mail.
func (s *TenantService) Create(ctx context.Context, p authz.Principal, in CreateTenantInput) (*CreateResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Owner.Email))
	code := strings.ToLower(strings.TrimSpace(in.Code))

	existing, uerr := s.repo.GetUserByEmail(ctx, email)
	exists := uerr == nil
	if uerr != nil && !model.IsNoRows(uerr) {
		return nil, apperr.Internal(uerr)
	}
	var hash string
	if !exists && in.Owner.Password != "" {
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
	var inviteToken string
	var inviteExp time.Time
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
		res.Tenant = tenantToDTO(t)

		var ownerID uuid.UUID
		switch {
		case exists:
			ownerID, res.OwnerSetup = existing.ID, "existing_account"
		case hash != "":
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
		default:
			inv, tok, err := CreateInTx(ctx, r, s.audit, s.opts.InvitationTTL, t.ID, email, in.Owner.FullName,
				[]uuid.UUID{owner.ID}, &p.UserID)
			if err != nil {
				return err
			}
			inviteToken, inviteExp, res.OwnerSetup = tok, inv.ExpiresAt, "invited"
			return nil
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
	if inviteToken != "" {
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		sent := SendInvitationEmail(sendCtx, s.mail, s.opts.AppBaseURL, email, res.Tenant.Name, "The platform administrator", inviteToken, inviteExp) == nil
		res.InvitationEmailSent = &sent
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
		out[i] = tenantToDTO(t)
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
	d := tenantToDTO(t)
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
			out = tenantToDTO(t)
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
		out = tenantToDTO(updated)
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

type UpdateTenantInput struct {
	Name                  *string
	PasswordMinLength     *int32
	PasswordRequireUpper  *bool
	PasswordRequireLower  *bool
	PasswordRequireNumber *bool
	PasswordRequireSymbol *bool
	RequireMFA            *bool
	IfMatch               string
}

func (s *TenantService) Update(ctx context.Context, id uuid.UUID, in UpdateTenantInput, platform bool) (*TenantDTO, error) {
	var out TenantDTO
	err := s.tx.WithTx(ctx, func(r TenantStore) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if model.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(t.Version) {
			return apperr.VersionMismatch()
		}
		next := model.UpdateTenantParams{ID: id, Name: t.Name, PasswordMinLength: t.PasswordMinLength,
			PasswordRequireUpper: t.PasswordRequireUpper, PasswordRequireLower: t.PasswordRequireLower,
			PasswordRequireNumber: t.PasswordRequireNumber, PasswordRequireSymbol: t.PasswordRequireSymbol, RequireMfa: t.RequireMfa}
		changes := map[string]any{}
		set := func(field string, from, to any) { changes[field] = map[string]any{"from": from, "to": to} }
		if in.Name != nil && strings.TrimSpace(*in.Name) != t.Name {
			next.Name = strings.TrimSpace(*in.Name)
			set("name", t.Name, next.Name)
		}
		if in.PasswordMinLength != nil && *in.PasswordMinLength != t.PasswordMinLength {
			next.PasswordMinLength = *in.PasswordMinLength
			set("password_min_length", t.PasswordMinLength, next.PasswordMinLength)
		}
		setBool := func(field string, v *bool, cur bool, dst *bool) {
			if v != nil && *v != cur {
				*dst = *v
				set(field, cur, *v)
			}
		}
		setBool("password_require_upper", in.PasswordRequireUpper, t.PasswordRequireUpper, &next.PasswordRequireUpper)
		setBool("password_require_lower", in.PasswordRequireLower, t.PasswordRequireLower, &next.PasswordRequireLower)
		setBool("password_require_number", in.PasswordRequireNumber, t.PasswordRequireNumber, &next.PasswordRequireNumber)
		setBool("password_require_symbol", in.PasswordRequireSymbol, t.PasswordRequireSymbol, &next.PasswordRequireSymbol)
		setBool("require_mfa", in.RequireMFA, t.RequireMfa, &next.RequireMfa)
		if len(changes) == 0 {
			out = tenantToDTO(t)
			return nil
		}
		updated, err := r.UpdateTenant(ctx, next)
		if err != nil {
			return err
		}
		out = tenantToDTO(updated)
		action := ActionTenantSettingsUpdated
		if platform {
			action = ActionTenantUpdated
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &id, Action: action, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"changes": changes}})
	})
	if err != nil {
		return nil, tenantMapErr(err)
	}
	return &out, nil
}

// ---------------------------------------------------------------------------
// Dashboard statistics
// ---------------------------------------------------------------------------

type DailyLogins struct {
	Day       string `json:"day" example:"2026-11-30"`
	Succeeded int32  `json:"succeeded" example:"42"`
	Failed    int32  `json:"failed" example:"3"`
}

type Stats struct {
	Users struct {
		Total      int32 `json:"total" example:"57"`
		Active     int32 `json:"active" example:"52"`
		Disabled   int32 `json:"disabled" example:"5"`
		MFAEnabled int32 `json:"mfa_enabled" example:"20"`
		Locked     int32 `json:"locked" example:"1"`
	} `json:"users"`
	Roles              int32         `json:"roles" example:"6"`
	ActiveSessions     int32         `json:"active_sessions" example:"31"`
	PendingInvitations int32         `json:"pending_invitations" example:"4"`
	ActiveAPIKeys      int32         `json:"active_api_keys" example:"2"`
	Logins             []DailyLogins `json:"logins_last_30_days"`
}

func (s *TenantService) Stats(ctx context.Context, tenantID uuid.UUID) (*Stats, error) {
	us, err := s.repo.GetTenantUserStats(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	oc, err := s.repo.GetTenantObjectCounts(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	days, err := s.repo.GetTenantDailyLogins(ctx, model.GetTenantDailyLoginsParams{TenantID: &tenantID, Days: 30})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	st := &Stats{Roles: oc.Roles, ActiveSessions: oc.ActiveSessions, PendingInvitations: oc.PendingInvitations,
		ActiveAPIKeys: oc.ActiveApiKeys, Logins: make([]DailyLogins, 0, len(days))}
	st.Users.Total, st.Users.Active, st.Users.Disabled = us.TotalUsers, us.ActiveUsers, us.DisabledUsers
	st.Users.MFAEnabled, st.Users.Locked = us.MfaEnabledUsers, us.LockedUsers
	for _, d := range days {
		st.Logins = append(st.Logins, DailyLogins{Day: d.Day.Format("2006-01-02"), Succeeded: d.Succeeded, Failed: d.Failed})
	}
	return st, nil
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
	UpdateTenant(ctx context.Context, arg model.UpdateTenantParams) (model.Tenant, error)
	UpdateTenantStatus(ctx context.Context, arg model.UpdateTenantStatusParams) (model.Tenant, error)
	GetTenantUserStats(ctx context.Context, tenantID uuid.UUID) (model.GetTenantUserStatsRow, error)
	GetTenantObjectCounts(ctx context.Context, tenantID uuid.UUID) (model.GetTenantObjectCountsRow, error)
	GetTenantDailyLogins(ctx context.Context, arg model.GetTenantDailyLoginsParams) ([]model.GetTenantDailyLoginsRow, error)
	RevokeTenantSessions(ctx context.Context, arg model.RevokeTenantSessionsParams) ([]uuid.UUID, error)

	CreateRole(ctx context.Context, arg model.CreateRoleParams) (model.Role, error)
	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	CreateUser(ctx context.Context, arg model.CreateUserParams) (model.User, error)
	UpsertMembership(ctx context.Context, arg model.UpsertMembershipParams) (model.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg model.AddUserRolesParams) error
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg model.RevokeOpenInvitationsForEmailParams) error
	CreateInvitation(ctx context.Context, arg model.CreateInvitationParams) (model.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg model.AddInvitationRolesParams) error
}

// Compile-time check that model.Queries implements the interface.
var _ TenantStore = (*model.Queries)(nil)
