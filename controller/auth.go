// Package controller holds the API handlers (one file per area: auth, tenant,
// user, role, audit, platform) and the business rules they apply. Handlers
// read and validate the request, call the business rules, which call the
// model (sqlc-generated SQL functions), and write the response.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/reqctx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/token"
)

type AuthController struct{ svc *AuthService }

func NewAuthController(svc *AuthService) *AuthController { return &AuthController{svc: svc} }

// ---------------------------------------------------------------------------
// Public endpoints
// ---------------------------------------------------------------------------

type LoginRequest struct {
	Email      string `json:"email" binding:"required,email,max=320" example:"owner@neosofttech.test"`
	Password   string `json:"password" binding:"required,max=128" example:"Passw0rd!"`
	TenantCode string `json:"tenant_code" binding:"omitempty,max=50" example:"neosofttech"`
}

// Login godoc
// @Summary      Log in
// @Description  Email + password + organization code. Returns an access token (JWT, 15 min) and a rotating refresh token (7 days), both scoped to ONE organization. Platform super-admins omit tenant_code to get a platform-scoped token.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body LoginRequest true "Credentials"
// @Success      200 {object} httpx.DataResponse[controller.TokenResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      401 {object} httpx.ErrorBody "INVALID_CREDENTIALS or TENANT_SUSPENDED"
// @Failure      429 {object} httpx.ErrorBody "RATE_LIMITED"
// @Router       /auth/login [post]
func (h *AuthController) Login(c *gin.Context) {
	var req LoginRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Login(c.Request.Context(), LoginInput{Email: req.Email, Password: req.Password, TenantCode: req.TenantCode})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required,max=200"`
}

// Refresh godoc
// @Summary      Refresh tokens (rotation)
// @Description  Consumes the refresh token and returns a new access + refresh token pair. Re-using an old refresh token revokes the whole session (theft detection).
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body RefreshRequest true "Refresh token"
// @Success      200 {object} httpx.DataResponse[controller.TokenResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Router       /auth/refresh [post]
func (h *AuthController) Refresh(c *gin.Context) {
	var req RefreshRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Refresh(c.Request.Context(), req.RefreshToken)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// ---------------------------------------------------------------------------
// Authenticated user endpoints
// ---------------------------------------------------------------------------

// Logout godoc
// @Summary      Log out (revoke current session)
// @Tags         Auth
// @Produce      json
// @Security     BearerAuth
// @Success      204
// @Failure      401 {object} httpx.ErrorBody
// @Router       /auth/logout [post]
func (h *AuthController) Logout(c *gin.Context) {
	if err := h.svc.Logout(c.Request.Context(), authz.MustPrincipal(c)); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

type SwitchTenantRequest struct {
	TenantCode string `json:"tenant_code" binding:"required,max=50" example:"airtel"`
}

// SwitchTenant godoc
// @Summary      Switch organization
// @Description  Returns new tokens scoped to another organization the user belongs to and revokes the current session.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body SwitchTenantRequest true "Target organization"
// @Success      200 {object} httpx.DataResponse[controller.TokenResponse]
// @Failure      404 {object} httpx.ErrorBody "not a member (indistinguishable from not existing)"
// @Router       /auth/switch-tenant [post]
func (h *AuthController) SwitchTenant(c *gin.Context) {
	var req SwitchTenantRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.SwitchTenant(c.Request.Context(), authz.MustPrincipal(c), req.TenantCode)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// Me godoc
// @Summary      Current user
// @Description  Profile, current organization, roles, effective permissions and all memberships.
// @Tags         Me
// @Produce      json
// @Security     BearerAuth
// @Success      200 {object} httpx.DataResponse[controller.MeResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Router       /me [get]
func (h *AuthController) Me(c *gin.Context) {
	res, err := h.svc.Me(c.Request.Context(), authz.MustPrincipal(c))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type UpdateMeRequest struct {
	FullName string `json:"full_name" binding:"required,min=1,max=200" example:"Asha Sharma"`
}

// UpdateMe godoc
// @Summary      Update own profile
// @Tags         Me
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateMeRequest true "Profile"
// @Success      200 {object} httpx.DataResponse[controller.UserSummary]
// @Router       /me [patch]
func (h *AuthController) UpdateMe(c *gin.Context) {
	var req UpdateMeRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.UpdateProfile(c.Request.Context(), authz.MustPrincipal(c), req.FullName)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" binding:"required,max=128"`
	NewPassword     string `json:"new_password" binding:"required,max=128"`
}

// ChangePassword godoc
// @Summary      Change own password
// @Description  At least 8 characters with upper- and lowercase letters and a number. All other sessions are signed out.
// @Tags         Me
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body ChangePasswordRequest true "Passwords"
// @Success      204
// @Failure      400 {object} httpx.ErrorBody "WEAK_PASSWORD"
// @Failure      401 {object} httpx.ErrorBody "current password incorrect"
// @Router       /me/password [put]
func (h *AuthController) ChangePassword(c *gin.Context) {
	var req ChangePasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.ChangePassword(c.Request.Context(), authz.MustPrincipal(c), req.CurrentPassword, req.NewPassword); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

// SessionStore is the subset of the authz resolver the auth service needs.
type SessionStore interface {
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
	CheckMembership(ctx context.Context, tenantID, userID uuid.UUID) error
}

type Options struct {
	RefreshTTL time.Duration
}

type AuthService struct {
	repo     AuthStore
	tx       model.Tx[AuthStore]
	tokens   *token.TokenManager
	hasher   *security.Hasher
	sessions SessionStore
	audit    *Recorder
	metrics  *metrics.Metrics
	log      *slog.Logger
	opts     Options
	now      func() time.Time
}

func NewAuthService(repo AuthStore, tx model.Tx[AuthStore], tokens *token.TokenManager, hasher *security.Hasher,
	sessions SessionStore, rec *Recorder, m *metrics.Metrics, log *slog.Logger, opts Options) *AuthService {
	return &AuthService{repo: repo, tx: tx, tokens: tokens, hasher: hasher, sessions: sessions,
		audit: rec, metrics: m, log: log, opts: opts, now: time.Now}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type TenantSummary struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name" example:"NeoSoft Technologies"`
	Code string    `json:"code" example:"neosofttech"`
}

type UserSummary struct {
	ID              uuid.UUID `json:"id"`
	Email           string    `json:"email" example:"owner@neosofttech.test"`
	FullName        string    `json:"full_name" example:"Asha Owner"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
}

type TokenResponse struct {
	AccessToken      string         `json:"access_token"`
	RefreshToken     string         `json:"refresh_token"`
	TokenType        string         `json:"token_type" example:"Bearer"`
	ExpiresIn        int            `json:"expires_in" example:"900"`
	RefreshExpiresIn int            `json:"refresh_expires_in" example:"604800"`
	Scope            string         `json:"scope" example:"tenant"`
	Tenant           *TenantSummary `json:"tenant,omitempty"`
	User             UserSummary    `json:"user"`
}

func userSummary(u model.User) UserSummary {
	return UserSummary{ID: u.ID, Email: u.Email, FullName: u.FullName, IsPlatformAdmin: u.IsPlatformAdmin}
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

type LoginInput struct {
	Email      string
	Password   string
	TenantCode string
}

var errInvalidCredentials = apperr.Unauthenticated(apperr.CodeInvalidCredentials, "invalid e-mail, password or organization code")

// Login verifies credentials and returns tokens scoped to one tenant (or the
// platform scope for super-admins who omit tenant_code).
func (s *AuthService) Login(ctx context.Context, in LoginInput) (*TokenResponse, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	code := strings.ToLower(strings.TrimSpace(in.TenantCode))

	user, err := s.repo.GetUserByEmail(ctx, email)
	if model.IsNoRows(err) {
		s.hasher.CompareDummy(in.Password) // equalise timing: no user enumeration
		s.loginFailed(ctx, nil, nil, email, "unknown_email")
		return nil, errInvalidCredentials
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !s.hasher.Compare(user.PasswordHash, in.Password) {
		s.loginFailed(ctx, nil, &user.ID, email, "bad_password")
		return nil, errInvalidCredentials
	}
	if user.Status != "active" {
		s.loginFailed(ctx, nil, &user.ID, email, "user_disabled")
		return nil, errInvalidCredentials
	}

	scope, tenant, err := s.resolveLoginScope(ctx, user, code)
	if err != nil {
		return nil, err
	}
	var tr *TokenResponse
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		var err error
		if tr, err = s.issueSession(ctx, r, user, tenant, scope); err != nil {
			return err
		}
		if err := r.RecordLoginSuccess(ctx, user.ID); err != nil {
			return err
		}
		var tid *uuid.UUID
		if tenant != nil {
			tid = &tenant.ID
		}
		return s.audit.Record(ctx, r, Entry{
			TenantID: tid, Action: ActionLoginSucceeded, TargetType: "user", TargetID: user.ID.String(),
			ActorID: &user.ID, ActorEmail: user.Email, ActorType: string(authz.ActorUser),
			Metadata: map[string]any{"scope": string(scope)},
		})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	s.metrics.Logins.WithLabelValues("success").Inc()
	return tr, nil
}

// resolveLoginScope decides which tenant (if any) the session is bound to.
func (s *AuthService) resolveLoginScope(ctx context.Context, user model.User, code string) (authz.Scope, *model.Tenant, error) {
	if code == "" {
		if !user.IsPlatformAdmin {
			return "", nil, apperr.Invalid("tenant_code is required").
				WithDetails([]map[string]string{{"field": "tenant_code", "rule": "required", "message": "is required"}})
		}
		return authz.ScopePlatform, nil, nil
	}
	t, err := s.repo.GetTenantByCode(ctx, code)
	if model.IsNoRows(err) {
		s.loginFailed(ctx, nil, &user.ID, user.Email, "unknown_tenant")
		return "", nil, errInvalidCredentials
	}
	if err != nil {
		return "", nil, apperr.Internal(err)
	}
	m, err := s.repo.GetMembership(ctx, model.GetMembershipParams{TenantID: t.ID, UserID: user.ID})
	if model.IsNoRows(err) {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "not_a_member")
		return "", nil, errInvalidCredentials
	}
	if err != nil {
		return "", nil, apperr.Internal(err)
	}
	if t.Status != "active" {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "tenant_suspended")
		return "", nil, apperr.Unauthenticated(apperr.CodeTenantSuspended, "this organization is suspended")
	}
	if m.Status != "active" {
		s.loginFailed(ctx, &t.ID, &user.ID, user.Email, "membership_disabled")
		return "", nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is disabled")
	}
	return authz.ScopeTenant, &t, nil
}

// issueSession creates a session + refresh token and signs an access token.
func (s *AuthService) issueSession(ctx context.Context, r AuthStore, user model.User, tenant *model.Tenant, scope authz.Scope) (*TokenResponse, error) {
	meta := reqctx.From(ctx)
	var tid *uuid.UUID
	var tenantID uuid.UUID
	var summary *TenantSummary
	if tenant != nil {
		tid, tenantID = &tenant.ID, tenant.ID
		summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
	}
	refreshExp := s.now().Add(s.opts.RefreshTTL)
	sess, err := r.CreateSession(ctx, model.CreateSessionParams{
		UserID: user.ID, TenantID: tid, UserAgent: authTruncate(meta.UserAgent, 512), IpAddress: meta.IP, ExpiresAt: refreshExp,
	})
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	refresh := security.RandomToken(32)
	if _, err := r.CreateRefreshToken(ctx, model.CreateRefreshTokenParams{
		SessionID: sess.ID, TokenHash: security.HashToken(refresh), ExpiresAt: refreshExp,
	}); err != nil {
		return nil, fmt.Errorf("create refresh token: %w", err)
	}
	access, _, err := s.tokens.IssueAccess(token.AccessTokenInput{
		UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: sess.ID, Scope: scope,
		Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin,
	})
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
		Scope: string(scope), Tenant: summary, User: userSummary(user),
	}, nil
}

func (s *AuthService) loginFailed(ctx context.Context, tenantID, userID *uuid.UUID, email, reason string) {
	s.metrics.Logins.WithLabelValues("failure").Inc()
	target := ""
	if userID != nil {
		target = userID.String()
	}
	if err := s.audit.Record(ctx, s.repo, Entry{
		TenantID: tenantID, Action: ActionLoginFailed, TargetType: "user", TargetID: target,
		ActorEmail: email, ActorType: "anonymous", Metadata: map[string]any{"reason": reason},
	}); err != nil {
		s.log.Error("audit login failure", "error", err)
	}
}

// ---------------------------------------------------------------------------
// Refresh / logout / switch tenant
// ---------------------------------------------------------------------------

var errInvalidRefresh = apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid or expired refresh token")

// Refresh rotates the refresh token: the presented token is consumed and a new
// pair is issued for the SAME tenant. Presenting an already-used token means
// it was stolen (or replayed), so the whole session is revoked.
func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	rt, err := s.repo.GetRefreshTokenByHash(ctx, security.HashToken(refreshToken))
	if model.IsNoRows(err) {
		return nil, errInvalidRefresh
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if rt.UsedAt != nil {
		s.revokeForReuse(ctx, rt)
		return nil, apperr.Unauthenticated(apperr.CodeSessionRevoked, "refresh token reuse detected; the session was revoked")
	}
	if rt.SessionRevokedAt != nil || rt.ExpiresAt.Before(s.now()) {
		return nil, errInvalidRefresh
	}
	user, err := s.repo.GetUserByID(ctx, rt.UserID)
	if err != nil || user.Status != "active" {
		return nil, errInvalidRefresh
	}
	var tenant *model.Tenant
	scope := authz.ScopePlatform
	if rt.TenantID != nil {
		scope = authz.ScopeTenant
		if err := s.sessions.CheckMembership(ctx, *rt.TenantID, user.ID); err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is no longer active")
		}
		t, err := s.repo.GetTenantByID(ctx, *rt.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		tenant = &t
	}

	var out *TokenResponse
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		n, err := r.MarkRefreshTokenUsed(ctx, rt.ID)
		if err != nil {
			return err
		}
		if n == 0 { // a concurrent request consumed it first
			return errReuse
		}
		refreshExp := s.now().Add(s.opts.RefreshTTL)
		refresh := security.RandomToken(32)
		if _, err := r.CreateRefreshToken(ctx, model.CreateRefreshTokenParams{
			SessionID: rt.SessionID, TokenHash: security.HashToken(refresh), ExpiresAt: refreshExp,
		}); err != nil {
			return err
		}
		if err := r.TouchSession(ctx, model.TouchSessionParams{ID: rt.SessionID, ExpiresAt: refreshExp}); err != nil {
			return err
		}
		var tenantID uuid.UUID
		var summary *TenantSummary
		if tenant != nil {
			tenantID = tenant.ID
			summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
		}
		access, _, err := s.tokens.IssueAccess(token.AccessTokenInput{
			UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: rt.SessionID, Scope: scope,
			Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin,
		})
		if err != nil {
			return err
		}
		out = &TokenResponse{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
			ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
			Scope: string(scope), Tenant: summary, User: userSummary(user)}
		return nil
	})
	if errors.Is(err, errReuse) {
		s.revokeForReuse(ctx, rt)
		return nil, apperr.Unauthenticated(apperr.CodeSessionRevoked, "refresh token reuse detected; the session was revoked")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return out, nil
}

var errReuse = errors.New("refresh token reuse")

func (s *AuthService) revokeForReuse(ctx context.Context, rt model.GetRefreshTokenByHashRow) {
	reason := "refresh_token_reuse"
	if _, err := s.repo.RevokeSession(ctx, model.RevokeSessionParams{ID: rt.SessionID, Reason: &reason}); err != nil {
		s.log.Error("revoke session after reuse", "error", err)
	}
	s.sessions.MarkSessionsRevoked(ctx, rt.SessionID)
	_ = s.audit.Record(ctx, s.repo, Entry{TenantID: rt.TenantID, Action: ActionRefreshReuse,
		TargetType: "session", TargetID: rt.SessionID.String(), ActorID: &rt.UserID, ActorType: "user"})
}

// Logout revokes the caller's current session.
func (s *AuthService) Logout(ctx context.Context, p authz.Principal) error {
	reason := "logout"
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		if _, err := r.RevokeSession(ctx, model.RevokeSessionParams{ID: p.SessionID, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionLogout,
			TargetType: "session", TargetID: p.SessionID.String()})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, p.SessionID)
	return nil
}

// SwitchTenant exchanges the current session for one scoped to another tenant
// the user belongs to. The old session is revoked.
func (s *AuthService) SwitchTenant(ctx context.Context, p authz.Principal, tenantCode string) (*TokenResponse, error) {
	user, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "user not found")
	}
	t, err := s.repo.GetTenantByCode(ctx, strings.ToLower(strings.TrimSpace(tenantCode)))
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("organization")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	m, err := s.repo.GetMembership(ctx, model.GetMembershipParams{TenantID: t.ID, UserID: user.ID})
	if model.IsNoRows(err) {
		return nil, apperr.NotFound("organization") // not a member: indistinguishable from not existing
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if t.Status != "active" {
		return nil, apperr.ForbiddenCode(apperr.CodeTenantSuspended, "this organization is suspended")
	}
	if m.Status != "active" {
		return nil, apperr.Forbidden("your access to this organization is disabled")
	}
	var out *TokenResponse
	reason := "switched_tenant"
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		var err error
		if out, err = s.issueSession(ctx, r, user, &t, authz.ScopeTenant); err != nil {
			return err
		}
		if _, err := r.RevokeSession(ctx, model.RevokeSessionParams{ID: p.SessionID, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &t.ID, Action: ActionTenantSwitched,
			TargetType: "tenant", TargetID: t.ID.String(), ActorID: &user.ID, ActorEmail: user.Email,
			ActorType: "user", Metadata: map[string]any{"from_tenant_id": p.TenantID}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, p.SessionID)
	return out, nil
}

func authTruncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

type MembershipSummary struct {
	TenantID         uuid.UUID `json:"tenant_id"`
	Name             string    `json:"name"`
	Code             string    `json:"code"`
	TenantStatus     string    `json:"tenant_status" example:"active"`
	MembershipStatus string    `json:"membership_status" example:"active"`
	JoinedAt         time.Time `json:"joined_at"`
}

type RoleSummary struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	IsOwner bool      `json:"is_owner"`
}

type MeResponse struct {
	User        UserSummary         `json:"user"`
	Scope       string              `json:"scope" example:"tenant"`
	Tenant      *TenantSummary      `json:"tenant,omitempty"`
	Roles       []RoleSummary       `json:"roles"`
	Permissions []string            `json:"permissions"`
	Memberships []MembershipSummary `json:"memberships"`
}

// Me returns the caller's profile, current tenant, roles, effective
// permissions and the list of tenants they can switch to.
func (s *AuthService) Me(ctx context.Context, p authz.Principal) (*MeResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	out := &MeResponse{User: userSummary(u), Scope: string(p.Scope), Permissions: p.Permissions.Codes(), Roles: []RoleSummary{}}
	if p.Scope == authz.ScopeTenant {
		t, err := s.repo.GetTenantByID(ctx, p.TenantID)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		out.Tenant = &TenantSummary{ID: t.ID, Name: t.Name, Code: t.Code}
		roles, err := s.repo.ListUserRoles(ctx, model.ListUserRolesParams{TenantID: p.TenantID, UserID: p.UserID})
		if err != nil {
			return nil, apperr.Internal(err)
		}
		for _, r := range roles {
			out.Roles = append(out.Roles, RoleSummary{ID: r.ID, Name: r.Name, IsOwner: r.IsOwner})
		}
	}
	ms, err := s.repo.ListUserTenants(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out.Memberships = make([]MembershipSummary, 0, len(ms))
	for _, m := range ms {
		out.Memberships = append(out.Memberships, MembershipSummary{TenantID: m.ID, Name: m.Name, Code: m.Code,
			TenantStatus: m.TenantStatus, MembershipStatus: m.MembershipStatus, JoinedAt: m.JoinedAt})
	}
	return out, nil
}

// UpdateProfile lets a user change their own display name.
func (s *AuthService) UpdateProfile(ctx context.Context, p authz.Principal, fullName string) (*UserSummary, error) {
	var out UserSummary
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		before, err := r.GetUserByIDForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		u, err := r.UpdateUserProfile(ctx, model.UpdateUserProfileParams{ID: p.UserID, FullName: strings.TrimSpace(fullName)})
		if err != nil {
			return err
		}
		out = userSummary(u)
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionUserUpdated,
			TargetType: "user", TargetID: p.UserID.String(),
			Metadata: map[string]any{"self": true, "changes": map[string]any{"full_name": map[string]string{"from": before.FullName, "to": u.FullName}}}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &out, nil
}

// WeakPassword builds the standard error for password-policy violations.
func WeakPassword(problems []string) error {
	return &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
		Message: "password does not meet the password policy", Details: map[string]any{"password": problems}}
}

// ChangePassword verifies the current password, enforces the policy and
// signs out every other session.
func (s *AuthService) ChangePassword(ctx context.Context, p authz.Principal, current, next string) error {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return apperr.NotFound("user")
	}
	if !s.hasher.Compare(u.PasswordHash, current) {
		return apperr.Unauthenticated(apperr.CodeInvalidCredentials, "current password is incorrect")
	}
	if current == next {
		return apperr.Invalid("the new password must be different from the current one")
	}
	if problems := security.BasePolicy.Validate(next); len(problems) > 0 {
		return WeakPassword(problems)
	}
	hash, err := s.hasher.Hash(next)
	if err != nil {
		return apperr.Internal(err)
	}
	var revoked []uuid.UUID
	reason := "password_changed"
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		if err := r.UpdateUserPassword(ctx, model.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		ids, err := r.RevokeUserSessions(ctx, model.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: p.SessionID, Reason: &reason})
		if err != nil {
			return err
		}
		revoked = ids
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionUserPasswordChanged,
			TargetType: "user", TargetID: u.ID.String(), Metadata: map[string]any{"other_sessions_revoked": len(ids)}})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, revoked...)
	return nil
}

// AuthStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type AuthStore interface {
	Writer

	GetUserByID(ctx context.Context, id uuid.UUID) (model.User, error)
	GetUserByEmail(ctx context.Context, email string) (model.User, error)
	GetUserByIDForUpdate(ctx context.Context, id uuid.UUID) (model.User, error)
	UpdateUserProfile(ctx context.Context, arg model.UpdateUserProfileParams) (model.User, error)
	UpdateUserPassword(ctx context.Context, arg model.UpdateUserPasswordParams) error
	RecordLoginSuccess(ctx context.Context, id uuid.UUID) error

	GetTenantByID(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	GetTenantByCode(ctx context.Context, code string) (model.Tenant, error)
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]model.ListUserTenantsRow, error)
	ListUserRoles(ctx context.Context, arg model.ListUserRolesParams) ([]model.Role, error)

	CreateSession(ctx context.Context, arg model.CreateSessionParams) (model.Session, error)
	TouchSession(ctx context.Context, arg model.TouchSessionParams) error
	RevokeSession(ctx context.Context, arg model.RevokeSessionParams) (int64, error)
	RevokeUserSessions(ctx context.Context, arg model.RevokeUserSessionsParams) ([]uuid.UUID, error)
	CreateRefreshToken(ctx context.Context, arg model.CreateRefreshTokenParams) (model.RefreshToken, error)
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (model.GetRefreshTokenByHashRow, error)
	MarkRefreshTokenUsed(ctx context.Context, id uuid.UUID) (int64, error)
}

// Compile-time check that model.Queries implements the interface.
var _ AuthStore = (*model.Queries)(nil)
