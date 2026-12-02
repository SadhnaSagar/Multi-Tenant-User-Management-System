// Package controller holds the API handlers (one file per area: auth, tenant,
// user, role, invitation, apikey, audit, platform) and the business rules
// they apply. Handlers read and validate the request, call the business
// rules, which call the model (sqlc-generated SQL functions), and write the
// response.
package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/mailer"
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
// @Description  Email + password + organization code. Returns an access token (JWT, 15 min) and a rotating refresh token (7 days), both scoped to ONE organization. Platform super-admins omit tenant_code to get a platform-scoped token. If the user has 2FA enabled, the response contains mfa_required=true and an mfa_token to exchange at /auth/login/mfa.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body LoginRequest true "Credentials"
// @Success      200 {object} httpx.DataResponse[controller.LoginResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      401 {object} httpx.ErrorBody "INVALID_CREDENTIALS or TENANT_SUSPENDED"
// @Failure      423 {object} httpx.ErrorBody "ACCOUNT_LOCKED"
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

type MFALoginRequest struct {
	MFAToken string `json:"mfa_token" binding:"required"`
	Code     string `json:"code" binding:"required,min=6,max=12" example:"123456"`
}

// LoginMFA godoc
// @Summary      Complete login with a 2FA code
// @Description  Exchange the mfa_token from /auth/login plus a 6-digit authenticator code (or a backup code) for tokens.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body MFALoginRequest true "MFA challenge"
// @Success      200 {object} httpx.DataResponse[controller.TokenResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      423 {object} httpx.ErrorBody
// @Router       /auth/login/mfa [post]
func (h *AuthController) LoginMFA(c *gin.Context) {
	var req MFALoginRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.LoginMFA(c.Request.Context(), MFALoginInput{MFAToken: req.MFAToken, Code: req.Code})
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

type ForgotPasswordRequest struct {
	Email string `json:"email" binding:"required,email,max=320" example:"owner@neosofttech.test"`
}

// ForgotPassword godoc
// @Summary      Request a password reset e-mail
// @Description  Always returns 202 (does not reveal whether the e-mail exists). The link is valid for 30 minutes and works once.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body ForgotPasswordRequest true "E-mail"
// @Success      202 {object} httpx.MessageResponse
// @Failure      429 {object} httpx.ErrorBody
// @Router       /auth/password/forgot [post]
func (h *AuthController) ForgotPassword(c *gin.Context) {
	var req ForgotPasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.ForgotPassword(c.Request.Context(), req.Email); err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(202, httpx.MessageResponse{Message: "if an account exists for this e-mail, a reset link has been sent"})
}

type ResetPasswordRequest struct {
	Token       string `json:"token" binding:"required,max=200"`
	NewPassword string `json:"new_password" binding:"required,max=128" example:"N3w-Passw0rd!"`
}

// ResetPassword godoc
// @Summary      Reset password with an e-mailed token
// @Description  Sets a new password, unlocks the account and signs out every session.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body ResetPasswordRequest true "Token + new password"
// @Success      200 {object} httpx.MessageResponse
// @Failure      400 {object} httpx.ErrorBody "invalid/expired token or WEAK_PASSWORD"
// @Router       /auth/password/reset [post]
func (h *AuthController) ResetPassword(c *gin.Context) {
	var req ResetPasswordRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.ResetPassword(c.Request.Context(), req.Token, req.NewPassword); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, httpx.MessageResponse{Message: "password updated; please log in"})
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
// @Description  The strictest password policy among the user's organizations applies. All other sessions are signed out.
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

// MyPermissions godoc
// @Summary      My effective permissions
// @Description  Lets a frontend show/hide actions without hard-coding roles.
// @Tags         Me
// @Produce      json
// @Security     BearerAuth
// @Success      200 {object} httpx.DataResponse[[]string]
// @Router       /me/permissions [get]
func (h *AuthController) MyPermissions(c *gin.Context) {
	httpx.OK(c, authz.MustPrincipal(c).Permissions.Codes())
}

type CheckRequest struct {
	Permissions []string `json:"permissions" binding:"required,min=1,max=50" example:"user:create,user:delete"`
}

type CheckResponse struct {
	Allowed bool            `json:"allowed"`
	Results map[string]bool `json:"results"`
}

// Check godoc
// @Summary      Check permissions
// @Description  Returns, for each requested permission, whether the caller holds it; allowed is true only if all are held.
// @Tags         Me
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Security     ApiKeyAuth
// @Param        body body CheckRequest true "Permissions to check"
// @Success      200 {object} httpx.DataResponse[controller.CheckResponse]
// @Router       /authz/check [post]
func (h *AuthController) Check(c *gin.Context) {
	var req CheckRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	p := authz.MustPrincipal(c)
	res := CheckResponse{Allowed: true, Results: map[string]bool{}}
	for _, code := range req.Permissions {
		ok := p.Has(code)
		res.Results[code] = ok
		res.Allowed = res.Allowed && ok
	}
	httpx.OK(c, res)
}

// SetupMFA godoc
// @Summary      Start 2FA enrolment
// @Description  Returns a TOTP secret, otpauth:// URL and a QR code (PNG data URL) for Google Authenticator & co.
// @Tags         Me
// @Produce      json
// @Security     BearerAuth
// @Success      200 {object} httpx.DataResponse[controller.MFASetupResponse]
// @Failure      409 {object} httpx.ErrorBody
// @Router       /me/mfa/setup [post]
func (h *AuthController) SetupMFA(c *gin.Context) {
	res, err := h.svc.SetupMFA(c.Request.Context(), authz.MustPrincipal(c))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type MFACodeRequest struct {
	Code string `json:"code" binding:"required,min=6,max=12" example:"123456"`
}

// EnableMFA godoc
// @Summary      Confirm 2FA enrolment
// @Description  Verifies a code from the authenticator and enables 2FA. Returns 10 one-time backup codes (shown only once). Refresh your token afterwards if your organization required enrolment.
// @Tags         Me
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body MFACodeRequest true "Authenticator code"
// @Success      200 {object} httpx.DataResponse[controller.MFAEnableResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Router       /me/mfa/enable [post]
func (h *AuthController) EnableMFA(c *gin.Context) {
	var req MFACodeRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.EnableMFA(c.Request.Context(), authz.MustPrincipal(c), req.Code)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

type DisableMFARequest struct {
	Password string `json:"password" binding:"required,max=128"`
	Code     string `json:"code" binding:"required,min=6,max=12"`
}

// DisableMFA godoc
// @Summary      Disable 2FA
// @Tags         Me
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body DisableMFARequest true "Password + code"
// @Success      204
// @Failure      403 {object} httpx.ErrorBody "an organization enforces 2FA"
// @Router       /me/mfa/disable [post]
func (h *AuthController) DisableMFA(c *gin.Context) {
	var req DisableMFARequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.DisableMFA(c.Request.Context(), authz.MustPrincipal(c), req.Password, req.Code); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

// ListMySessions godoc
// @Summary      My active sessions (devices)
// @Tags         Me
// @Produce      json
// @Security     BearerAuth
// @Success      200 {object} httpx.DataResponse[[]controller.SessionDTO]
// @Router       /me/sessions [get]
func (h *AuthController) ListMySessions(c *gin.Context) {
	res, err := h.svc.ListMySessions(c.Request.Context(), authz.MustPrincipal(c))
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// RevokeMySession godoc
// @Summary      Sign out one device
// @Tags         Me
// @Security     BearerAuth
// @Param        id path string true "Session id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Router       /me/sessions/{id} [delete]
func (h *AuthController) RevokeMySession(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "session")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	if err := h.svc.RevokeMySession(c.Request.Context(), authz.MustPrincipal(c), id); err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.NoContent(c)
}

type RevokedCount struct {
	Revoked int `json:"revoked" example:"3"`
}

// RevokeAllMySessions godoc
// @Summary      Log out everywhere
// @Tags         Me
// @Produce      json
// @Security     BearerAuth
// @Param        keep_current query bool false "Keep the current session signed in"
// @Success      200 {object} httpx.DataResponse[controller.RevokedCount]
// @Router       /me/sessions [delete]
func (h *AuthController) RevokeAllMySessions(c *gin.Context) {
	n, err := h.svc.RevokeAllMySessions(c.Request.Context(), authz.MustPrincipal(c), c.Query("keep_current") == "true")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, RevokedCount{Revoked: n})
}

// ListUserSessions godoc
// @Summary      A member's active sessions
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[[]controller.SessionDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/sessions [get]
func (h *AuthController) ListUserSessions(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.ListUserSessions(c.Request.Context(), authz.MustPrincipal(c), id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, res)
}

// RevokeUserSessions godoc
// @Summary      Force-logout a member
// @Description  Revokes all of the member's sessions in this organization.
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "User id"
// @Success      200 {object} httpx.DataResponse[controller.RevokedCount]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/sessions [delete]
func (h *AuthController) RevokeUserSessions(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "user")
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	n, err := h.svc.RevokeUserSessions(c.Request.Context(), authz.MustPrincipal(c), id)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.OK(c, RevokedCount{Revoked: n})
}

// SessionStore is the subset of the authz resolver the auth service needs.
type SessionStore interface {
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
	CheckMembership(ctx context.Context, tenantID, userID uuid.UUID) error
	Permissions(ctx context.Context, tenantID, userID uuid.UUID) (authz.PermissionSet, error)
}

type AuthOptions struct {
	RefreshTTL       time.Duration
	MaxLoginAttempts int
	LockoutDuration  time.Duration
	PasswordResetTTL time.Duration
	AppBaseURL       string
	MFAIssuer        string
}

type AuthService struct {
	repo     AuthStore
	tx       model.Tx[AuthStore]
	tokens   *token.TokenManager
	hasher   *security.Hasher
	enc      *security.Encryptor
	sessions SessionStore
	rdb      *redis.Client
	mail     mailer.Sender
	audit    *Recorder
	metrics  *metrics.Metrics
	log      *slog.Logger
	opts     AuthOptions
	now      func() time.Time
}

func NewAuthService(repo AuthStore, tx model.Tx[AuthStore], tokens *token.TokenManager, hasher *security.Hasher,
	enc *security.Encryptor, sessions SessionStore, rdb *redis.Client, mail mailer.Sender,
	rec *Recorder, m *metrics.Metrics, log *slog.Logger, opts AuthOptions) *AuthService {
	if opts.MFAIssuer == "" {
		opts.MFAIssuer = "UserManagement"
	}
	return &AuthService{repo: repo, tx: tx, tokens: tokens, hasher: hasher, enc: enc, sessions: sessions,
		rdb: rdb, mail: mail, audit: rec, metrics: m, log: log, opts: opts, now: time.Now}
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
	MFAEnabled      bool      `json:"mfa_enabled"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
}

type TokenResponse struct {
	AccessToken      string         `json:"access_token"`
	RefreshToken     string         `json:"refresh_token"`
	TokenType        string         `json:"token_type" example:"Bearer"`
	ExpiresIn        int            `json:"expires_in" example:"900"`
	RefreshExpiresIn int            `json:"refresh_expires_in" example:"604800"`
	Scope            string         `json:"scope" example:"tenant"`
	MFASetupRequired bool           `json:"mfa_setup_required"`
	Tenant           *TenantSummary `json:"tenant,omitempty"`
	User             UserSummary    `json:"user"`
}

// LoginResponse is either a token pair or an MFA challenge.
type LoginResponse struct {
	MFARequired bool   `json:"mfa_required"`
	MFAToken    string `json:"mfa_token,omitempty"`
	*TokenResponse
}

func userSummary(u model.User) UserSummary {
	return UserSummary{ID: u.ID, Email: u.Email, FullName: u.FullName, MFAEnabled: u.MfaEnabled, IsPlatformAdmin: u.IsPlatformAdmin}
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
// platform scope for super-admins who omit tenant_code). If the user has MFA
// enabled an MFA challenge token is returned instead.
func (s *AuthService) Login(ctx context.Context, in LoginInput) (*LoginResponse, error) {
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
	if user.LockedUntil != nil && user.LockedUntil.After(s.now()) {
		s.loginFailed(ctx, nil, &user.ID, email, "account_locked")
		return nil, apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": user.LockedUntil.UTC()})
	}
	if !s.hasher.Compare(user.PasswordHash, in.Password) {
		return nil, s.registerFailure(ctx, user, nil, "bad_password")
	}
	if user.Status != "active" {
		s.loginFailed(ctx, nil, &user.ID, email, "user_disabled")
		return nil, errInvalidCredentials
	}

	scope, tenant, err := s.resolveLoginScope(ctx, user, code)
	if err != nil {
		return nil, err
	}
	var tenantID uuid.UUID
	if tenant != nil {
		tenantID = tenant.ID
	}

	if user.MfaEnabled {
		tok, err := s.tokens.IssueMFAChallenge(user.ID, tenantID, user.Email, scope)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		s.metrics.Logins.WithLabelValues("mfa_challenge").Inc()
		return &LoginResponse{MFARequired: true, MFAToken: tok}, nil
	}

	tr, err := s.completeLogin(ctx, user, tenant, scope, false, map[string]any{"mfa": false})
	if err != nil {
		return nil, err
	}
	return &LoginResponse{TokenResponse: tr}, nil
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

type MFALoginInput struct {
	MFAToken string
	Code     string
}

// LoginMFA completes a login that required a second factor (TOTP or backup code).
func (s *AuthService) LoginMFA(ctx context.Context, in MFALoginInput) (*TokenResponse, error) {
	claims, err := s.tokens.Parse(in.MFAToken, token.TokenTypeMFA)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid or expired MFA token; log in again")
	}
	userID, tenantID, _, err := claims.IDs()
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
	}
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
	}
	if user.LockedUntil != nil && user.LockedUntil.After(s.now()) {
		return nil, apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": user.LockedUntil.UTC()})
	}
	method, ok, err := s.verifySecondFactor(ctx, user, in.Code)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var tp *uuid.UUID
	if tenantID != uuid.Nil {
		tp = &tenantID
	}
	if !ok {
		return nil, s.registerFailure(ctx, user, tp, "bad_mfa_code")
	}

	var tenant *model.Tenant
	scope := authz.Scope(claims.Scope)
	if scope == authz.ScopeTenant {
		t, err := s.repo.GetTenantByID(ctx, tenantID)
		if err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "invalid MFA token")
		}
		if err := s.sessions.CheckMembership(ctx, t.ID, user.ID); err != nil {
			return nil, apperr.Unauthenticated(apperr.CodeUnauthorized, "your access to this organization is not active")
		}
		tenant = &t
	}
	return s.completeLogin(ctx, user, tenant, scope, true, map[string]any{"mfa": true, "mfa_method": method})
}

// completeLogin opens a session, issues tokens and records the success.
func (s *AuthService) completeLogin(ctx context.Context, user model.User, tenant *model.Tenant, scope authz.Scope,
	mfaVerified bool, md map[string]any) (*TokenResponse, error) {
	var tr *TokenResponse
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		var err error
		tr, err = s.issueSession(ctx, r, user, tenant, scope, mfaVerified)
		if err != nil {
			return err
		}
		if err := r.RecordLoginSuccess(ctx, user.ID); err != nil {
			return err
		}
		var tid *uuid.UUID
		if tenant != nil {
			tid = &tenant.ID
		}
		md["scope"] = string(scope)
		return s.audit.Record(ctx, r, Entry{
			TenantID: tid, Action: ActionLoginSucceeded, TargetType: "user", TargetID: user.ID.String(),
			ActorID: &user.ID, ActorEmail: user.Email, ActorType: string(authz.ActorUser), Metadata: md,
		})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	s.metrics.Logins.WithLabelValues("success").Inc()
	return tr, nil
}

// issueSession creates a session + refresh token and signs an access token.
func (s *AuthService) issueSession(ctx context.Context, r AuthStore, user model.User, tenant *model.Tenant,
	scope authz.Scope, mfaVerified bool) (*TokenResponse, error) {
	meta := reqctx.From(ctx)
	var tid *uuid.UUID
	var summary *TenantSummary
	mfaSetup := false
	if tenant != nil {
		tid = &tenant.ID
		summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
		mfaSetup = tenant.RequireMfa && !user.MfaEnabled
	}
	refreshExp := s.now().Add(s.opts.RefreshTTL)
	sess, err := r.CreateSession(ctx, model.CreateSessionParams{
		UserID: user.ID, TenantID: tid, UserAgent: authTruncate(meta.UserAgent, 512), IpAddress: meta.IP,
		MfaVerified: mfaVerified, ExpiresAt: refreshExp,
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
	var tenantID uuid.UUID
	if tenant != nil {
		tenantID = tenant.ID
	}
	access, _, err := s.tokens.IssueAccess(token.AccessTokenInput{
		UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: sess.ID, Scope: scope,
		Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin, MFASetup: mfaSetup,
	})
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
		Scope: string(scope), MFASetupRequired: mfaSetup, Tenant: summary, User: userSummary(user),
	}, nil
}

// registerFailure counts a failed attempt and locks the account at the threshold.
func (s *AuthService) registerFailure(ctx context.Context, user model.User, tenantID *uuid.UUID, reason string) error {
	row, err := s.repo.RecordLoginFailure(ctx, model.RecordLoginFailureParams{
		ID: user.ID, MaxAttempts: int32(s.opts.MaxLoginAttempts), LockSeconds: int32(s.opts.LockoutDuration.Seconds()),
	})
	if err != nil {
		return apperr.Internal(err)
	}
	action := ActionLoginFailed
	if reason == "bad_mfa_code" {
		action = ActionMFAFailed
	}
	s.loginFailedAction(ctx, action, tenantID, &user.ID, user.Email, reason)
	if row.LockedUntil != nil && row.LockedUntil.After(s.now()) && row.FailedLoginCount == 0 {
		s.metrics.Logins.WithLabelValues("locked").Inc()
		_ = s.audit.Record(ctx, s.repo, Entry{TenantID: tenantID, Action: ActionAccountLocked,
			TargetType: "user", TargetID: user.ID.String(), ActorEmail: user.Email,
			Metadata: map[string]any{"locked_until": row.LockedUntil.UTC()}})
		s.sendAsync("account_locked", mailer.AccountLockedEmail(user.Email, *row.LockedUntil))
		return apperr.Locked("too many failed attempts; the account is temporarily locked").
			WithDetails(map[string]any{"locked_until": row.LockedUntil.UTC()})
	}
	if reason == "bad_mfa_code" {
		return apperr.Unauthenticated(apperr.CodeInvalidMFACode, "invalid authentication code")
	}
	return errInvalidCredentials
}

func (s *AuthService) loginFailed(ctx context.Context, tenantID, userID *uuid.UUID, email, reason string) {
	s.loginFailedAction(ctx, ActionLoginFailed, tenantID, userID, email, reason)
}

func (s *AuthService) loginFailedAction(ctx context.Context, action string, tenantID, userID *uuid.UUID, email, reason string) {
	s.metrics.Logins.WithLabelValues("failure").Inc()
	target := ""
	if userID != nil {
		target = userID.String()
	}
	if err := s.audit.Record(ctx, s.repo, Entry{
		TenantID: tenantID, Action: action, TargetType: "user", TargetID: target,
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
// pair is issued. Presenting an already-used token means it was stolen (or
// replayed), so the whole session is revoked.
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
		mfaSetup := false
		var summary *TenantSummary
		if tenant != nil {
			tenantID = tenant.ID
			mfaSetup = tenant.RequireMfa && !user.MfaEnabled
			summary = &TenantSummary{ID: tenant.ID, Name: tenant.Name, Code: tenant.Code}
		}
		access, _, err := s.tokens.IssueAccess(token.AccessTokenInput{
			UserID: user.ID, Email: user.Email, TenantID: tenantID, SessionID: rt.SessionID, Scope: scope,
			Platform: scope == authz.ScopePlatform && user.IsPlatformAdmin, MFASetup: mfaSetup,
		})
		if err != nil {
			return err
		}
		out = &TokenResponse{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
			ExpiresIn: int(s.tokens.AccessTTL().Seconds()), RefreshExpiresIn: int(s.opts.RefreshTTL.Seconds()),
			Scope: string(scope), MFASetupRequired: mfaSetup, Tenant: summary, User: userSummary(user)}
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
	sess, err := s.repo.GetSession(ctx, p.SessionID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if user.MfaEnabled && !sess.MfaVerified {
		return nil, apperr.ForbiddenCode(apperr.CodeMFARequired, "log in again with your authentication code")
	}

	var out *TokenResponse
	reason := "switched_tenant"
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		var err error
		out, err = s.issueSession(ctx, r, user, &t, authz.ScopeTenant, sess.MfaVerified)
		if err != nil {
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

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// sendAsync delivers an e-mail without blocking the request. (A transactional
// outbox would make delivery durable; listed as a next step in the design doc.)
func (s *AuthService) sendAsync(kind string, msg mailer.Message) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := s.mail.Send(ctx, msg); err != nil {
			s.metrics.EmailsSent.WithLabelValues(kind, "error").Inc()
			s.log.Error("send email failed", "type", kind, "error", err)
			return
		}
		s.metrics.EmailsSent.WithLabelValues(kind, "sent").Inc()
	}()
}

func authTruncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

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
	User             UserSummary         `json:"user"`
	Scope            string              `json:"scope" example:"tenant"`
	Tenant           *TenantSummary      `json:"tenant,omitempty"`
	Roles            []RoleSummary       `json:"roles"`
	Permissions      []string            `json:"permissions"`
	MFASetupRequired bool                `json:"mfa_setup_required"`
	Memberships      []MembershipSummary `json:"memberships"`
}

// Me returns the caller's profile, current tenant, roles, effective
// permissions and the list of tenants they can switch to.
func (s *AuthService) Me(ctx context.Context, p authz.Principal) (*MeResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	out := &MeResponse{User: userSummary(u), Scope: string(p.Scope), Permissions: p.Permissions.Codes(),
		Roles: []RoleSummary{}, MFASetupRequired: p.MFASetupPending}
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

// PasswordPolicyFor returns the effective policy for a user: the platform base
// policy merged with the strictest policy of every tenant they belong to.
func PasswordPolicyFor(ctx context.Context, repo interface {
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (model.GetStrictestPasswordPolicyRow, error)
}, userID uuid.UUID) (security.PasswordPolicy, error) {
	row, err := repo.GetStrictestPasswordPolicy(ctx, userID)
	if err != nil {
		return security.PasswordPolicy{}, err
	}
	return security.BasePolicy.Merge(security.PasswordPolicy{
		MinLength: int(row.MinLength), RequireUpper: row.RequireUpper, RequireLower: row.RequireLower,
		RequireNumber: row.RequireNumber, RequireSymbol: row.RequireSymbol,
	}), nil
}

// WeakPassword builds the standard error for policy violations.
func WeakPassword(problems []string) error {
	return &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
		Message: "password does not meet the organization's password policy", Details: map[string]any{"password": problems}}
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
	policy, err := PasswordPolicyFor(ctx, s.repo, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if problems := policy.Validate(next); len(problems) > 0 {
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
		if err := r.InvalidateUserResetTokens(ctx, u.ID); err != nil {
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
	s.sendAsync("password_changed", mailer.PasswordChangedEmail(u.Email))
	return nil
}

// ---------------------------------------------------------------------------
// MFA (TOTP)
// ---------------------------------------------------------------------------

type MFASetupResponse struct {
	Secret     string `json:"secret" example:"JBSWY3DPEHPK3PXP"`
	OTPAuthURL string `json:"otpauth_url" example:"otpauth://totp/UserManagement:owner@neosofttech.test?..."`
	QRCodePNG  string `json:"qr_code_png" example:"data:image/png;base64,iVBORw0..."`
}

// SetupMFA generates a new TOTP secret (stored encrypted, not yet active).
func (s *AuthService) SetupMFA(ctx context.Context, p authz.Principal) (*MFASetupResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	if u.MfaEnabled {
		return nil, apperr.Conflict(apperr.CodeConflict, "two-factor authentication is already enabled")
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: s.opts.MFAIssuer, AccountName: u.Email})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	enc, err := s.enc.Encrypt(key.Secret())
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if err := s.repo.SetUserMFASecret(ctx, model.SetUserMFASecretParams{ID: u.ID, MfaSecretEnc: &enc}); err != nil {
		return nil, apperr.Internal(err)
	}
	img, err := key.Image(220, 220)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, apperr.Internal(err)
	}
	return &MFASetupResponse{Secret: key.Secret(), OTPAuthURL: key.URL(),
		QRCodePNG: "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
}

type MFAEnableResponse struct {
	BackupCodes []string `json:"backup_codes" example:"k7f3-9xqp,2mzt-c8wh"`
}

const backupCodeCount = 10

// EnableMFA activates MFA after the user proves their authenticator works and
// returns one-time backup codes (shown once).
func (s *AuthService) EnableMFA(ctx context.Context, p authz.Principal, code string) (*MFAEnableResponse, error) {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return nil, apperr.NotFound("user")
	}
	if u.MfaEnabled {
		return nil, apperr.Conflict(apperr.CodeConflict, "two-factor authentication is already enabled")
	}
	if u.MfaSecretEnc == nil {
		return nil, apperr.Conflict(apperr.CodeConflict, "call /me/mfa/setup first")
	}
	ok, err := s.validateTOTP(ctx, u, code)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !ok {
		return nil, apperr.Invalid("invalid authentication code").WithDetails(map[string]string{"code": "does not match"})
	}
	codes := make([]string, backupCodeCount)
	hashes := make([]string, backupCodeCount)
	for i := range codes {
		codes[i] = security.BackupCode()
		h, err := bcrypt.GenerateFromPassword([]byte(codes[i]), bcrypt.DefaultCost)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		hashes[i] = string(h)
	}
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		if err := r.EnableUserMFA(ctx, u.ID); err != nil {
			return err
		}
		if err := r.DeleteUserBackupCodes(ctx, u.ID); err != nil {
			return err
		}
		for _, h := range hashes {
			if err := r.InsertBackupCode(ctx, model.InsertBackupCodeParams{UserID: u.ID, CodeHash: h}); err != nil {
				return err
			}
		}
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionUserMFAEnabled,
			TargetType: "user", TargetID: u.ID.String()})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &MFAEnableResponse{BackupCodes: codes}, nil
}

// DisableMFA turns MFA off (password + current code required). Not allowed
// while any of the user's organizations enforces MFA.
func (s *AuthService) DisableMFA(ctx context.Context, p authz.Principal, password, code string) error {
	u, err := s.repo.GetUserByID(ctx, p.UserID)
	if err != nil {
		return apperr.NotFound("user")
	}
	if !u.MfaEnabled {
		return apperr.Conflict(apperr.CodeConflict, "two-factor authentication is not enabled")
	}
	if !s.hasher.Compare(u.PasswordHash, password) {
		return apperr.Unauthenticated(apperr.CodeInvalidCredentials, "password is incorrect")
	}
	if _, ok, err := s.verifySecondFactor(ctx, u, code); err != nil {
		return apperr.Internal(err)
	} else if !ok {
		return apperr.Invalid("invalid authentication code")
	}
	pol, err := s.repo.GetStrictestPasswordPolicy(ctx, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if pol.RequireMfa {
		return apperr.Forbidden("an organization you belong to requires two-factor authentication")
	}
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		if err := r.DisableUserMFA(ctx, u.ID); err != nil {
			return err
		}
		if err := r.DeleteUserBackupCodes(ctx, u.ID); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionUserMFADisabled,
			TargetType: "user", TargetID: u.ID.String()})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	return nil
}

// verifySecondFactor accepts a TOTP code or an unused backup code.
func (s *AuthService) verifySecondFactor(ctx context.Context, u model.User, code string) (string, bool, error) {
	code = strings.TrimSpace(code)
	if len(code) == 6 && isDigits(code) {
		ok, err := s.validateTOTP(ctx, u, code)
		return "totp", ok, err
	}
	norm := security.NormalizeBackupCode(code)
	codes, err := s.repo.ListUnusedBackupCodes(ctx, u.ID)
	if err != nil {
		return "", false, err
	}
	for _, bc := range codes {
		if bcrypt.CompareHashAndPassword([]byte(bc.CodeHash), []byte(norm)) == nil {
			n, err := s.repo.UseBackupCode(ctx, bc.ID)
			if err != nil {
				return "", false, err
			}
			return "backup_code", n == 1, nil
		}
	}
	return "backup_code", false, nil
}

// validateTOTP checks a code (±1 step clock skew) and rejects replays of the
// same code within its validity window.
func (s *AuthService) validateTOTP(ctx context.Context, u model.User, code string) (bool, error) {
	if u.MfaSecretEnc == nil {
		return false, nil
	}
	secret, err := s.enc.Decrypt(*u.MfaSecretEnc)
	if err != nil {
		return false, fmt.Errorf("decrypt mfa secret: %w", err)
	}
	// A malformed code yields an error from the library; it is simply an invalid code.
	if ok, _ := totp.ValidateCustom(code, secret, s.now().UTC(), totp.ValidateOpts{
		Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	}); !ok {
		return false, nil
	}
	fresh, err := s.rdb.SetNX(ctx, "mfa:used:"+u.ID.String()+":"+code, 1, 90*time.Second).Result()
	if err != nil {
		s.log.Warn("totp replay check unavailable", "error", err)
		return true, nil
	}
	return fresh, nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

type SessionDTO struct {
	ID          uuid.UUID      `json:"id"`
	Tenant      *TenantSummary `json:"tenant,omitempty"`
	UserAgent   string         `json:"user_agent" example:"Mozilla/5.0 ..."`
	IPAddress   string         `json:"ip_address" example:"203.0.113.7"`
	MFAVerified bool           `json:"mfa_verified"`
	Current     bool           `json:"current"`
	CreatedAt   time.Time      `json:"created_at"`
	LastUsedAt  time.Time      `json:"last_used_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
}

func (s *AuthService) ListMySessions(ctx context.Context, p authz.Principal) ([]SessionDTO, error) {
	rows, err := s.repo.ListUserSessions(ctx, p.UserID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]SessionDTO, 0, len(rows))
	for _, r := range rows {
		d := SessionDTO{ID: r.ID, UserAgent: r.UserAgent, IPAddress: r.IpAddress, MFAVerified: r.MfaVerified,
			Current: r.ID == p.SessionID, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt}
		if r.TenantID != nil && r.TenantName != nil {
			d.Tenant = &TenantSummary{ID: *r.TenantID, Name: *r.TenantName, Code: deref(r.TenantCode)}
		}
		out = append(out, d)
	}
	return out, nil
}

// RevokeMySession signs out one of the caller's own sessions (any device).
func (s *AuthService) RevokeMySession(ctx context.Context, p authz.Principal, sessionID uuid.UUID) error {
	reason := "revoked_by_user"
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		n, err := r.RevokeUserSession(ctx, model.RevokeUserSessionParams{ID: sessionID, UserID: p.UserID, Reason: &reason})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.NotFound("session")
		}
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionSessionRevoked,
			TargetType: "session", TargetID: sessionID.String()})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, sessionID)
	return nil
}

// RevokeAllMySessions signs the user out everywhere (optionally keeping the current session).
func (s *AuthService) RevokeAllMySessions(ctx context.Context, p authz.Principal, keepCurrent bool) (int, error) {
	keep := uuid.Nil
	if keepCurrent {
		keep = p.SessionID
	}
	reason := "logout_everywhere"
	var ids []uuid.UUID
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		var err error
		ids, err = r.RevokeUserSessions(ctx, model.RevokeUserSessionsParams{UserID: p.UserID, KeepSessionID: keep, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: TenantPtr(p.TenantID), Action: ActionUserSessionsRevoked,
			TargetType: "user", TargetID: p.UserID.String(), Metadata: map[string]any{"count": len(ids), "self": true}})
	})
	if err != nil {
		return 0, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, ids...)
	return len(ids), nil
}

// ListUserSessions lets an admin see a member's active sessions in this tenant.
func (s *AuthService) ListUserSessions(ctx context.Context, p authz.Principal, userID uuid.UUID) ([]SessionDTO, error) {
	if _, err := s.repo.GetMembership(ctx, model.GetMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
		if model.IsNoRows(err) {
			return nil, apperr.NotFound("user")
		}
		return nil, apperr.Internal(err)
	}
	rows, err := s.repo.ListTenantUserSessions(ctx, model.ListTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]SessionDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, SessionDTO{ID: r.ID, UserAgent: r.UserAgent, IPAddress: r.IpAddress, MFAVerified: r.MfaVerified,
			Current: r.ID == p.SessionID, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, ExpiresAt: r.ExpiresAt})
	}
	return out, nil
}

// RevokeUserSessions force-logs-out a member from this tenant.
func (s *AuthService) RevokeUserSessions(ctx context.Context, p authz.Principal, userID uuid.UUID) (int, error) {
	reason := "revoked_by_admin"
	var ids []uuid.UUID
	err := s.tx.WithTx(ctx, func(r AuthStore) error {
		if _, err := r.GetMembership(ctx, model.GetMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			if model.IsNoRows(err) {
				return apperr.NotFound("user")
			}
			return err
		}
		var err error
		ids, err = r.RevokeTenantUserSessions(ctx, model.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionUserSessionsRevoked,
			TargetType: "user", TargetID: userID.String(), Metadata: map[string]any{"count": len(ids)}})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return 0, err
		}
		return 0, apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, ids...)
	return len(ids), nil
}

// ---------------------------------------------------------------------------
// Forgot / reset password
// ---------------------------------------------------------------------------

// ForgotPassword always succeeds from the caller's point of view (no account
// enumeration). If the account exists, a one-time reset link is e-mailed.
func (s *AuthService) ForgotPassword(ctx context.Context, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	u, err := s.repo.GetUserByEmail(ctx, email)
	if model.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return apperr.Internal(err)
	}
	if u.Status != "active" {
		return nil
	}
	token := security.RandomToken(32)
	exp := s.now().Add(s.opts.PasswordResetTTL)
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		if err := r.InvalidateUserResetTokens(ctx, u.ID); err != nil {
			return err
		}
		if err := r.CreatePasswordResetToken(ctx, model.CreatePasswordResetTokenParams{
			UserID: u.ID, TokenHash: security.HashToken(token), ExpiresAt: exp}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{Action: ActionPasswordResetRequest, TargetType: "user",
			TargetID: u.ID.String(), ActorEmail: u.Email, ActorType: "anonymous"})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	link := s.opts.AppBaseURL + "/reset-password?token=" + url.QueryEscape(token)
	s.sendAsync("password_reset", mailer.PasswordResetEmail(u.Email, link, s.opts.PasswordResetTTL))
	return nil
}

// ResetPassword consumes a reset token, sets the new password, unlocks the
// account and signs out every session.
func (s *AuthService) ResetPassword(ctx context.Context, token, newPassword string) error {
	rt, err := s.repo.GetPasswordResetToken(ctx, security.HashToken(token))
	if model.IsNoRows(err) {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	if err != nil {
		return apperr.Internal(err)
	}
	if rt.UsedAt != nil || rt.ExpiresAt.Before(s.now()) {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	u, err := s.repo.GetUserByID(ctx, rt.UserID)
	if err != nil {
		return apperr.Invalid("this reset link is invalid or has expired")
	}
	policy, err := PasswordPolicyFor(ctx, s.repo, u.ID)
	if err != nil {
		return apperr.Internal(err)
	}
	if problems := policy.Validate(newPassword); len(problems) > 0 {
		return WeakPassword(problems)
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return apperr.Internal(err)
	}
	var revoked []uuid.UUID
	reason := "password_reset"
	err = s.tx.WithTx(ctx, func(r AuthStore) error {
		n, err := r.UsePasswordResetToken(ctx, rt.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Invalid("this reset link is invalid or has expired")
		}
		if err := r.UpdateUserPassword(ctx, model.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		revoked, err = r.RevokeUserSessions(ctx, model.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: uuid.Nil, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, Entry{Action: ActionPasswordResetDone, TargetType: "user",
			TargetID: u.ID.String(), ActorID: &u.ID, ActorEmail: u.Email, ActorType: "user",
			Metadata: map[string]any{"sessions_revoked": len(revoked)}})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, revoked...)
	s.sendAsync("password_changed", mailer.PasswordChangedEmail(u.Email))
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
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
	RecordLoginFailure(ctx context.Context, arg model.RecordLoginFailureParams) (model.RecordLoginFailureRow, error)
	RecordLoginSuccess(ctx context.Context, id uuid.UUID) error
	SetUserMFASecret(ctx context.Context, arg model.SetUserMFASecretParams) error
	EnableUserMFA(ctx context.Context, id uuid.UUID) error
	DisableUserMFA(ctx context.Context, id uuid.UUID) error
	InsertBackupCode(ctx context.Context, arg model.InsertBackupCodeParams) error
	ListUnusedBackupCodes(ctx context.Context, userID uuid.UUID) ([]model.UserBackupCode, error)
	UseBackupCode(ctx context.Context, id uuid.UUID) (int64, error)
	DeleteUserBackupCodes(ctx context.Context, userID uuid.UUID) error
	GetStrictestPasswordPolicy(ctx context.Context, userID uuid.UUID) (model.GetStrictestPasswordPolicyRow, error)

	GetTenantByID(ctx context.Context, id uuid.UUID) (model.Tenant, error)
	GetTenantByCode(ctx context.Context, code string) (model.Tenant, error)
	GetMembership(ctx context.Context, arg model.GetMembershipParams) (model.TenantMembership, error)
	ListUserTenants(ctx context.Context, userID uuid.UUID) ([]model.ListUserTenantsRow, error)
	ListUserRoles(ctx context.Context, arg model.ListUserRolesParams) ([]model.Role, error)

	CreateSession(ctx context.Context, arg model.CreateSessionParams) (model.Session, error)
	GetSession(ctx context.Context, id uuid.UUID) (model.Session, error)
	TouchSession(ctx context.Context, arg model.TouchSessionParams) error
	RevokeSession(ctx context.Context, arg model.RevokeSessionParams) (int64, error)
	RevokeUserSession(ctx context.Context, arg model.RevokeUserSessionParams) (int64, error)
	RevokeUserSessions(ctx context.Context, arg model.RevokeUserSessionsParams) ([]uuid.UUID, error)
	RevokeTenantUserSessions(ctx context.Context, arg model.RevokeTenantUserSessionsParams) ([]uuid.UUID, error)
	ListUserSessions(ctx context.Context, userID uuid.UUID) ([]model.ListUserSessionsRow, error)
	ListTenantUserSessions(ctx context.Context, arg model.ListTenantUserSessionsParams) ([]model.Session, error)
	CreateRefreshToken(ctx context.Context, arg model.CreateRefreshTokenParams) (model.RefreshToken, error)
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (model.GetRefreshTokenByHashRow, error)
	MarkRefreshTokenUsed(ctx context.Context, id uuid.UUID) (int64, error)

	CreatePasswordResetToken(ctx context.Context, arg model.CreatePasswordResetTokenParams) error
	GetPasswordResetToken(ctx context.Context, tokenHash string) (model.PasswordResetToken, error)
	UsePasswordResetToken(ctx context.Context, id uuid.UUID) (int64, error)
	InvalidateUserResetTokens(ctx context.Context, userID uuid.UUID) error
}

// Compile-time check that model.Queries implements the interface.
var _ AuthStore = (*model.Queries)(nil)
