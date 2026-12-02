// Invitation controller: implements e-mail invitations: an admin invites a person
// by e-mail with pre-selected roles; the person accepts via a one-time link
// (creating an account if they don't have one). Also provides bulk CSV import.

package controller

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
)

type InvitationController struct{ svc *InvitationService }

func NewInvitationController(svc *InvitationService) *InvitationController {
	return &InvitationController{svc: svc}
}

type CreateInvitationRequest struct {
	Email    string      `json:"email" binding:"required,email,max=320" example:"new.hire@example.com"`
	FullName string      `json:"full_name" binding:"max=200" example:"New Hire"`
	RoleIDs  []uuid.UUID `json:"role_ids" binding:"max=50" swaggertype:"array,string"`
}

// Create godoc
// @Summary      Invite a person
// @Description  Sends an e-mail with a one-time link (valid 7 days). Works for brand-new people and for people who already have an account in another organization. Roles are assigned when the invitation is accepted.
// @Tags         Invitations
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
// @Param        body body CreateInvitationRequest true "Invitation"
// @Success      201 {object} httpx.DataResponse[controller.InvitationDTO]
// @Failure      403 {object} httpx.ErrorBody "FORBIDDEN or PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "ALREADY_MEMBER or INVITATION_EXISTS"
// @Router       /invitations [post]
func (h *InvitationController) Create(c *gin.Context) {
	var req CreateInvitationRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInvitationInput{Email: req.Email, FullName: req.FullName, RoleIDs: req.RoleIDs})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

type invitationListQuery struct {
	httpx.PageQuery
	Status string `form:"status" binding:"omitempty,oneof=pending accepted revoked expired"`
	Search string `form:"search" binding:"max=100"`
}

// List godoc
// @Summary      List invitations
// @Tags         Invitations
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        status query string false "pending | accepted | revoked | expired"
// @Param        search query string false "E-mail contains"
// @Param        page   query int false "Page"
// @Param        limit  query int false "Page size"
// @Success      200 {object} httpx.PageResponse[controller.InvitationDTO]
// @Router       /invitations [get]
func (h *InvitationController) List(c *gin.Context) {
	var q invitationListQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	page := q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, InvitationListFilter{Status: q.Status, Search: q.Search, Page: page})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, page, total))
}

// Revoke godoc
// @Summary      Revoke an invitation
// @Tags         Invitations
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "Invitation id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Failure      409 {object} httpx.ErrorBody
// @Router       /invitations/{id} [delete]
func (h *InvitationController) Revoke(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "invitation")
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

// Resend godoc
// @Summary      Resend an invitation
// @Description  Issues a new link (the previous one stops working) and resets the expiry.
// @Tags         Invitations
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        id path string true "Invitation id"
// @Success      200 {object} httpx.DataResponse[controller.InvitationDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /invitations/{id}/resend [post]
func (h *InvitationController) Resend(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "invitation")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Resend(c.Request.Context(), authz.MustPrincipal(c), id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// Import godoc
// @Summary      Bulk-invite users from CSV
// @Description  multipart/form-data with a "file" field. Header row: email,full_name,roles (roles = role names separated by ';'). Max 1000 rows / 2 MB. Returns a per-row report.
// @Tags         Users
// @Accept       multipart/form-data
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        file formData file true "CSV file"
// @Success      200 {object} httpx.DataResponse[controller.ImportReport]
// @Failure      400 {object} httpx.ErrorBody
// @Router       /users/import [post]
func (h *InvitationController) Import(c *gin.Context) {
	fh, err := c.FormFile("file")
	if err != nil {
		httpx.Fail(c, apperr.Invalid(`upload the CSV as multipart field "file"`))
		return
	}
	if fh.Size > 2<<20 {
		httpx.Fail(c, apperr.Invalid("the CSV file must be at most 2 MB"))
		return
	}
	f, err := fh.Open()
	if err != nil {
		httpx.Fail(c, apperr.Internal(err))
		return
	}
	defer func() { _ = f.Close() }()
	res, err := h.svc.Import(c.Request.Context(), authz.MustPrincipal(c), f)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// Preview godoc
// @Summary      Look up an invitation by token (public)
// @Description  Used by the accept page to show the organization and whether the person already has an account.
// @Tags         Invitations
// @Produce      json
// @Param        token path string true "Token from the e-mail link"
// @Success      200 {object} httpx.DataResponse[controller.PreviewDTO]
// @Failure      400 {object} httpx.ErrorBody "invalid/expired"
// @Router       /auth/invitations/{token} [get]
func (h *InvitationController) Preview(c *gin.Context) {
	res, err := h.svc.Preview(c.Request.Context(), c.Param("token"))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type AcceptRequest struct {
	Token    string `json:"token" binding:"required,max=200"`
	FullName string `json:"full_name" binding:"max=200" example:"New Hire"`
	Password string `json:"password" binding:"max=128" example:"Str0ng!Passw0rd"`
}

// Accept godoc
// @Summary      Accept an invitation (public)
// @Description  New people must provide full_name and password (organization policy applies). Existing account holders just accept; they then log in with their existing password.
// @Tags         Invitations
// @Accept       json
// @Produce      json
// @Param        body body AcceptRequest true "Acceptance"
// @Success      200 {object} httpx.DataResponse[controller.AcceptResult]
// @Failure      400 {object} httpx.ErrorBody "invalid/expired link or WEAK_PASSWORD"
// @Router       /auth/invitations/accept [post]
func (h *InvitationController) Accept(c *gin.Context) {
	var req AcceptRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Accept(c.Request.Context(), AcceptInput{Token: req.Token, FullName: req.FullName, Password: req.Password})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type InvitationRoleGuard interface {
	EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error
}

type InvitationInvalidator interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
}

type InvitationOptions struct {
	TTL        time.Duration
	AppBaseURL string
}

type InvitationService struct {
	repo    InvitationStore
	tx      model.Tx[InvitationStore]
	roles   InvitationRoleGuard
	cache   InvitationInvalidator
	hasher  *security.Hasher
	mail    mailer.Sender
	audit   *Recorder
	metrics *metrics.Metrics
	log     *slog.Logger
	opts    InvitationOptions
}

func NewInvitationService(repo InvitationStore, tx model.Tx[InvitationStore], roles InvitationRoleGuard, cache InvitationInvalidator, hasher *security.Hasher,
	mail mailer.Sender, rec *Recorder, m *metrics.Metrics, log *slog.Logger, opts InvitationOptions) *InvitationService {
	return &InvitationService{repo: repo, tx: tx, roles: roles, cache: cache, hasher: hasher, mail: mail, audit: rec, metrics: m, log: log, opts: opts}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type InvitationRole struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

type InvitationDTO struct {
	ID         uuid.UUID        `json:"id"`
	Email      string           `json:"email" example:"new.hire@example.com"`
	FullName   string           `json:"full_name" example:"New Hire"`
	Status     string           `json:"status" example:"pending"`
	Roles      []InvitationRole `json:"roles"`
	InvitedBy  *uuid.UUID       `json:"invited_by,omitempty"`
	ExpiresAt  time.Time        `json:"expires_at"`
	AcceptedAt *time.Time       `json:"accepted_at,omitempty"`
	RevokedAt  *time.Time       `json:"revoked_at,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	EmailSent  *bool            `json:"email_sent,omitempty"`
}

func status(i model.Invitation) string {
	switch {
	case i.AcceptedAt != nil:
		return "accepted"
	case i.RevokedAt != nil:
		return "revoked"
	case i.ExpiresAt.Before(time.Now()):
		return "expired"
	default:
		return "pending"
	}
}

func (s *InvitationService) toDTO(ctx context.Context, r InvitationStore, i model.Invitation) (InvitationDTO, error) {
	roles, err := r.ListInvitationRoles(ctx, model.ListInvitationRolesParams{TenantID: i.TenantID, InvitationID: i.ID})
	if err != nil {
		return InvitationDTO{}, err
	}
	refs := make([]InvitationRole, len(roles))
	for j, ro := range roles {
		refs[j] = InvitationRole{ID: ro.ID, Name: ro.Name}
	}
	return InvitationDTO{ID: i.ID, Email: i.Email, FullName: i.FullName, Status: status(i), Roles: refs, InvitedBy: i.InvitedBy,
		ExpiresAt: i.ExpiresAt, AcceptedAt: i.AcceptedAt, RevokedAt: i.RevokedAt, CreatedAt: i.CreatedAt}, nil
}

// ---------------------------------------------------------------------------
// Create / list / revoke / resend
// ---------------------------------------------------------------------------

type CreateInvitationInput struct {
	Email    string
	FullName string
	RoleIDs  []uuid.UUID
}

// Create invites a person to the caller's tenant and e-mails them a link.
func (s *InvitationService) Create(ctx context.Context, p authz.Principal, in CreateInvitationInput) (*InvitationDTO, error) {
	return s.create(ctx, p, in, false)
}

func (s *InvitationService) create(ctx context.Context, p authz.Principal, in CreateInvitationInput, async bool) (*InvitationDTO, error) {
	if err := s.roles.EnsureCanAssignRoles(ctx, p, in.RoleIDs); err != nil {
		return nil, err
	}
	var out InvitationDTO
	var token string
	err := s.tx.WithTx(ctx, func(r InvitationStore) error {
		inv, tok, err := CreateInTx(ctx, r, s.audit, s.opts.TTL, p.TenantID, in.Email, in.FullName, in.RoleIDs, invitationActorPtr(p))
		if err != nil {
			return err
		}
		token = tok
		out, err = s.toDTO(ctx, r, inv)
		return err
	})
	if err != nil {
		return nil, invitationMapErr(err)
	}
	if async {
		go s.sendInvitation(context.WithoutCancel(ctx), p, out.Email, token, out.ExpiresAt)
		return &out, nil
	}
	sent := s.sendInvitation(ctx, p, out.Email, token, out.ExpiresAt)
	out.EmailSent = &sent
	return &out, nil
}

// CreateInTx creates an invitation inside an existing transaction. It is
// also used by the tenant module to invite a new organization's owner.
func CreateInTx(ctx context.Context, r interface {
	Writer

	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg model.RevokeOpenInvitationsForEmailParams) error
	CreateInvitation(ctx context.Context, arg model.CreateInvitationParams) (model.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg model.AddInvitationRolesParams) error
}, rec *Recorder, ttl time.Duration, tenantID uuid.UUID, email, fullName string, roleIDs []uuid.UUID, invitedBy *uuid.UUID,
) (model.Invitation, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if u, err := r.GetUserByEmail(ctx, email); err == nil {
		if _, err := r.GetMembership(ctx, model.GetMembershipParams{TenantID: tenantID, UserID: u.ID}); err == nil {
			return model.Invitation{}, "", apperr.Conflict("ALREADY_MEMBER", "this person is already a member of the organization")
		} else if !model.IsNoRows(err) {
			return model.Invitation{}, "", err
		}
	} else if !model.IsNoRows(err) {
		return model.Invitation{}, "", err
	}
	if err := r.RevokeOpenInvitationsForEmail(ctx, model.RevokeOpenInvitationsForEmailParams{TenantID: tenantID, Email: email}); err != nil {
		return model.Invitation{}, "", err
	}
	token := security.RandomToken(32)
	inv, err := r.CreateInvitation(ctx, model.CreateInvitationParams{
		TenantID: tenantID, Email: email, FullName: strings.TrimSpace(fullName), TokenHash: security.HashToken(token),
		InvitedBy: invitedBy, ExpiresAt: time.Now().Add(ttl),
	})
	if err != nil {
		return model.Invitation{}, "", err
	}
	if len(roleIDs) > 0 {
		if err := r.AddInvitationRoles(ctx, model.AddInvitationRolesParams{TenantID: tenantID, InvitationID: inv.ID, RoleIds: roleIDs}); err != nil {
			return model.Invitation{}, "", err
		}
	}
	err = rec.Record(ctx, r, Entry{TenantID: &tenantID, Action: ActionInvitationCreated, TargetType: "invitation",
		TargetID: inv.ID.String(), Metadata: map[string]any{"email": email, "role_ids": roleIDs}})
	return inv, token, err
}

// SendInvitationEmail renders and delivers an invitation e-mail.
func SendInvitationEmail(ctx context.Context, m mailer.Sender, baseURL, to, tenantName, inviter, token string, expires time.Time) error {
	link := baseURL + "/accept-invite?token=" + url.QueryEscape(token)
	return m.Send(ctx, mailer.InvitationEmail(to, tenantName, inviter, link, expires))
}

func (s *InvitationService) sendInvitation(ctx context.Context, p authz.Principal, to, token string, expires time.Time) bool {
	t, err := s.repo.GetTenantByID(ctx, p.TenantID)
	if err != nil {
		s.log.Error("load tenant for invitation", "error", err)
		return false
	}
	inviter := p.Email
	if p.IsUser() {
		if u, err := s.repo.GetUserByID(ctx, p.UserID); err == nil {
			inviter = u.FullName
		}
	}
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := SendInvitationEmail(sendCtx, s.mail, s.opts.AppBaseURL, to, t.Name, inviter, token, expires); err != nil {
		s.metrics.EmailsSent.WithLabelValues("invitation", "error").Inc()
		s.log.Error("send invitation email", "error", err)
		return false
	}
	s.metrics.EmailsSent.WithLabelValues("invitation", "sent").Inc()
	return true
}

type InvitationListFilter struct {
	Status string
	Search string
	Page   httpx.PageQuery
}

func (s *InvitationService) List(ctx context.Context, tenantID uuid.UUID, f InvitationListFilter) ([]InvitationDTO, int64, error) {
	st, q := httpx.OptString(f.Status), httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListInvitations(ctx, model.ListInvitationsParams{TenantID: tenantID, Status: st, Search: q, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountInvitations(ctx, model.CountInvitationsParams{TenantID: tenantID, Status: st, Search: q})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]InvitationDTO, len(rows))
	for i, r := range rows {
		if out[i], err = s.toDTO(ctx, s.repo, r); err != nil {
			return nil, 0, apperr.Internal(err)
		}
	}
	return out, total, nil
}

func (s *InvitationService) Revoke(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	err := s.tx.WithTx(ctx, func(r InvitationStore) error {
		inv, err := r.GetInvitation(ctx, model.GetInvitationParams{TenantID: p.TenantID, ID: id})
		if model.IsNoRows(err) {
			return apperr.NotFound("invitation")
		}
		if err != nil {
			return err
		}
		n, err := r.RevokeInvitation(ctx, model.RevokeInvitationParams{TenantID: p.TenantID, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Conflict(apperr.CodeConflict, "invitation is already "+status(inv))
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionInvitationRevoked,
			TargetType: "invitation", TargetID: id.String(), Metadata: map[string]any{"email": inv.Email}})
	})
	return invitationMapErr(err)
}

// Resend issues a fresh link (the old one stops working) and extends expiry.
func (s *InvitationService) Resend(ctx context.Context, p authz.Principal, id uuid.UUID) (*InvitationDTO, error) {
	token := security.RandomToken(32)
	var out InvitationDTO
	err := s.tx.WithTx(ctx, func(r InvitationStore) error {
		inv, err := r.RenewInvitationToken(ctx, model.RenewInvitationTokenParams{TenantID: p.TenantID, ID: id,
			TokenHash: security.HashToken(token), ExpiresAt: time.Now().Add(s.opts.TTL)})
		if model.IsNoRows(err) {
			return apperr.NotFound("open invitation")
		}
		if err != nil {
			return err
		}
		if err := s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionInvitationResent,
			TargetType: "invitation", TargetID: id.String(), Metadata: map[string]any{"email": inv.Email}}); err != nil {
			return err
		}
		out, err = s.toDTO(ctx, r, inv)
		return err
	})
	if err != nil {
		return nil, invitationMapErr(err)
	}
	sent := s.sendInvitation(ctx, p, out.Email, token, out.ExpiresAt)
	out.EmailSent = &sent
	return &out, nil
}

// ---------------------------------------------------------------------------
// Public: preview & accept
// ---------------------------------------------------------------------------

type PreviewDTO struct {
	Email         string    `json:"email"`
	FullName      string    `json:"full_name"`
	TenantName    string    `json:"tenant_name" example:"NeoSoft Technologies"`
	TenantCode    string    `json:"tenant_code" example:"neosofttech"`
	AccountExists bool      `json:"account_exists"`
	ExpiresAt     time.Time `json:"expires_at"`
}

var errInvalidInvite = apperr.Invalid("this invitation link is invalid, expired or already used")

func (s *InvitationService) loadOpen(ctx context.Context, token string) (model.GetInvitationByTokenHashRow, error) {
	inv, err := s.repo.GetInvitationByTokenHash(ctx, security.HashToken(token))
	if model.IsNoRows(err) {
		return inv, errInvalidInvite
	}
	if err != nil {
		return inv, apperr.Internal(err)
	}
	if inv.AcceptedAt != nil || inv.RevokedAt != nil || inv.ExpiresAt.Before(time.Now()) || inv.TenantStatus != "active" {
		return inv, errInvalidInvite
	}
	return inv, nil
}

// Preview lets the accept page show who invited the person to what.
func (s *InvitationService) Preview(ctx context.Context, token string) (*PreviewDTO, error) {
	inv, err := s.loadOpen(ctx, token)
	if err != nil {
		return nil, err
	}
	_, uerr := s.repo.GetUserByEmail(ctx, inv.Email)
	return &PreviewDTO{Email: inv.Email, FullName: inv.FullName, TenantName: inv.TenantName, TenantCode: inv.TenantCode,
		AccountExists: uerr == nil, ExpiresAt: inv.ExpiresAt}, nil
}

type AcceptInput struct {
	Token    string
	FullName string
	Password string
}

type AcceptResult struct {
	TenantCode string `json:"tenant_code" example:"neosofttech"`
	Email      string `json:"email"`
	NewAccount bool   `json:"new_account"`
}

// Accept joins the tenant. Possession of the e-mailed link proves control of
// the e-mail address; a new account needs a name and a password that meets
// the tenant's policy.
func (s *InvitationService) Accept(ctx context.Context, in AcceptInput) (*AcceptResult, error) {
	inv, err := s.loadOpen(ctx, in.Token)
	if err != nil {
		return nil, err
	}
	existing, uerr := s.repo.GetUserByEmail(ctx, inv.Email)
	newAccount := model.IsNoRows(uerr)
	if uerr != nil && !newAccount {
		return nil, apperr.Internal(uerr)
	}
	var hash string
	name := strings.TrimSpace(in.FullName)
	if newAccount {
		if name == "" {
			name = inv.FullName
		}
		if name == "" {
			return nil, apperr.Invalid("full_name is required to create your account")
		}
		t, err := s.repo.GetTenantByID(ctx, inv.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		policy := security.BasePolicy.Merge(security.PasswordPolicy{MinLength: int(t.PasswordMinLength), RequireUpper: t.PasswordRequireUpper,
			RequireLower: t.PasswordRequireLower, RequireNumber: t.PasswordRequireNumber, RequireSymbol: t.PasswordRequireSymbol})
		if problems := policy.Validate(in.Password); len(problems) > 0 {
			return nil, &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
				Message: "password does not meet the organization's password policy", Details: map[string]any{"password": problems}}
		}
		if hash, err = s.hasher.Hash(in.Password); err != nil {
			return nil, apperr.Internal(err)
		}
	}
	err = s.tx.WithTx(ctx, func(r InvitationStore) error {
		n, err := r.AcceptInvitation(ctx, inv.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return errInvalidInvite
		}
		u := existing
		if newAccount {
			if u, err = r.CreateUser(ctx, model.CreateUserParams{Email: inv.Email, FullName: name, PasswordHash: hash}); err != nil {
				return err
			}
		}
		if _, err := r.UpsertMembership(ctx, model.UpsertMembershipParams{TenantID: inv.TenantID, UserID: u.ID, CreatedBy: inv.InvitedBy}); err != nil {
			return err
		}
		roles, err := r.ListInvitationRoles(ctx, model.ListInvitationRolesParams{TenantID: inv.TenantID, InvitationID: inv.ID})
		if err != nil {
			return err
		}
		if len(roles) > 0 {
			ids := make([]uuid.UUID, len(roles))
			for i, ro := range roles {
				ids[i] = ro.ID
			}
			if err := r.AddUserRoles(ctx, model.AddUserRolesParams{TenantID: inv.TenantID, UserID: u.ID, RoleIds: ids, AssignedBy: inv.InvitedBy}); err != nil {
				return err
			}
		}
		actor := authz.Principal{Type: authz.ActorUser, UserID: u.ID, Email: u.Email, TenantID: inv.TenantID}
		return s.audit.Record(ctx, r, Entry{TenantID: &inv.TenantID, Action: ActionInvitationAccepted, Actor: &actor,
			TargetType: "invitation", TargetID: inv.ID.String(), Metadata: map[string]any{"new_account": newAccount, "user_id": u.ID}})
	})
	if err != nil {
		return nil, invitationMapErr(err)
	}
	s.cache.Invalidate(ctx, inv.TenantID)
	return &AcceptResult{TenantCode: inv.TenantCode, Email: inv.Email, NewAccount: newAccount}, nil
}

// ---------------------------------------------------------------------------
// Bulk CSV import
// ---------------------------------------------------------------------------

const MaxImportRows = 1000

type ImportRow struct {
	Line   int    `json:"line" example:"3"`
	Email  string `json:"email" example:"ravi@example.com"`
	Status string `json:"status" example:"invited"` // invited | skipped | failed
	Error  string `json:"error,omitempty" example:"unknown role: Sales"`
}

type ImportReport struct {
	Total   int         `json:"total" example:"25"`
	Invited int         `json:"invited" example:"22"`
	Skipped int         `json:"skipped" example:"2"`
	Failed  int         `json:"failed" example:"1"`
	Rows    []ImportRow `json:"rows"`
}

// Import reads a CSV with header "email,full_name,roles" (roles = role names
// separated by ';') and sends an invitation per row. Each row is processed
// independently, so one bad row never blocks the rest; the report says
// exactly what happened to every line.
func (s *InvitationService) Import(ctx context.Context, p authz.Principal, src io.Reader) (*ImportReport, error) {
	cr := csv.NewReader(src)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil, apperr.Invalid("the CSV file is empty")
	}
	if err != nil {
		return nil, apperr.Invalid("could not read CSV header: " + err.Error())
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF")))] = i
	}
	if _, ok := col["email"]; !ok {
		return nil, apperr.Invalid(`the CSV header must contain an "email" column (optional: full_name, roles)`)
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}

	report := &ImportReport{Rows: []ImportRow{}}
	roleCache := map[string]uuid.UUID{}
	seen := map[string]bool{}
	line := 1
	for {
		rec, err := cr.Read()
		line++
		if errors.Is(err, io.EOF) {
			break
		}
		if report.Total >= MaxImportRows {
			return nil, apperr.Invalid(fmt.Sprintf("too many rows; the maximum is %d per file", MaxImportRows))
		}
		report.Total++
		row := ImportRow{Line: line}
		fail := func(msg string) {
			row.Status, row.Error = "failed", msg
			report.Failed++
			report.Rows = append(report.Rows, row)
		}
		if err != nil {
			fail("malformed CSV line: " + err.Error())
			continue
		}
		row.Email = strings.ToLower(get(rec, "email"))
		if _, err := mail.ParseAddress(row.Email); err != nil || row.Email == "" {
			fail("invalid e-mail address")
			continue
		}
		if seen[row.Email] {
			row.Status, row.Error = "skipped", "duplicate e-mail in file"
			report.Skipped++
			report.Rows = append(report.Rows, row)
			continue
		}
		seen[row.Email] = true

		var roleIDs []uuid.UUID
		var roleErr string
		for _, name := range strings.Split(get(rec, "roles"), ";") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			id, ok := roleCache[key]
			if !ok {
				ro, err := s.repo.GetRoleByName(ctx, model.GetRoleByNameParams{TenantID: p.TenantID, Name: name})
				if err != nil {
					roleErr = "unknown role: " + name
					break
				}
				id = ro.ID
				roleCache[key] = id
			}
			roleIDs = append(roleIDs, id)
		}
		if roleErr != "" {
			fail(roleErr)
			continue
		}
		_, err = s.create(ctx, p, CreateInvitationInput{Email: row.Email, FullName: get(rec, "full_name"), RoleIDs: roleIDs}, true)
		if err != nil {
			if ae, ok := apperr.As(err); ok && ae.Code == "ALREADY_MEMBER" {
				row.Status, row.Error = "skipped", "already a member"
				report.Skipped++
				report.Rows = append(report.Rows, row)
				continue
			}
			if ae, ok := apperr.As(err); ok && ae.Kind != apperr.KindInternal {
				fail(ae.Message)
				continue
			}
			fail("internal error")
			continue
		}
		row.Status = "invited"
		report.Invited++
		report.Rows = append(report.Rows, row)
	}
	_ = s.audit.Record(ctx, s.repo, Entry{TenantID: &p.TenantID, Action: ActionInvitationImport, TargetType: "tenant",
		TargetID: p.TenantID.String(), Metadata: map[string]any{"total": report.Total, "invited": report.Invited,
			"skipped": report.Skipped, "failed": report.Failed}})
	return report, nil
}

func invitationMapErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := apperr.As(err); ok {
		return err
	}
	if model.IsUniqueViolation(err, "invitations_tenant_email_open_key") {
		return apperr.Conflict("INVITATION_EXISTS", "an open invitation for this e-mail already exists; resend it instead")
	}
	if model.IsUniqueViolation(err, "users_email_active_key") {
		return apperr.Conflict("EMAIL_TAKEN", "an account with this e-mail was created meanwhile; open the link again")
	}
	return apperr.Internal(err)
}

func invitationActorPtr(p authz.Principal) *uuid.UUID {
	if p.Type != authz.ActorUser {
		return nil
	}
	id := p.UserID
	return &id
}

// InvitationStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type InvitationStore interface {
	Writer

	CreateInvitation(ctx context.Context, arg model.CreateInvitationParams) (model.Invitation, error)
	AddInvitationRoles(ctx context.Context, arg model.AddInvitationRolesParams) error
	ListInvitationRoles(ctx context.Context, arg model.ListInvitationRolesParams) ([]model.ListInvitationRolesRow, error)
	GetInvitation(ctx context.Context, arg model.GetInvitationParams) (model.Invitation, error)
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (model.GetInvitationByTokenHashRow, error)
	ListInvitations(ctx context.Context, arg model.ListInvitationsParams) ([]model.Invitation, error)
	CountInvitations(ctx context.Context, arg model.CountInvitationsParams) (int64, error)
	RevokeInvitation(ctx context.Context, arg model.RevokeInvitationParams) (int64, error)
	RevokeOpenInvitationsForEmail(ctx context.Context, arg model.RevokeOpenInvitationsForEmailParams) error
	RenewInvitationToken(ctx context.Context, arg model.RenewInvitationTokenParams) (model.Invitation, error)
	AcceptInvitation(ctx context.Context, id uuid.UUID) (int64, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (model.User, error)
	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	CreateUser(ctx context.Context, arg model.CreateUserParams) (model.User, error)
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
	UpsertMembership(ctx context.Context, arg model.UpsertMembershipParams) (model.TenantMembership, error)
	AddUserRoles(ctx context.Context, arg model.AddUserRolesParams) error
	GetRoleByName(ctx context.Context, arg model.GetRoleByNameParams) (model.Role, error)
}

// Compile-time check that model.Queries implements the interface.
var _ InvitationStore = (*model.Queries)(nil)
