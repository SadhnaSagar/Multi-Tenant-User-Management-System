package auth

import (
	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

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
// @Success      200 {object} httpx.DataResponse[auth.LoginResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      401 {object} httpx.ErrorBody "INVALID_CREDENTIALS or TENANT_SUSPENDED"
// @Failure      423 {object} httpx.ErrorBody "ACCOUNT_LOCKED"
// @Failure      429 {object} httpx.ErrorBody "RATE_LIMITED"
// @Router       /auth/login [post]
func (h *Handler) Login(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.TokenResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Failure      423 {object} httpx.ErrorBody
// @Router       /auth/login/mfa [post]
func (h *Handler) LoginMFA(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.TokenResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Router       /auth/refresh [post]
func (h *Handler) Refresh(c *gin.Context) {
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
func (h *Handler) ForgotPassword(c *gin.Context) {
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
func (h *Handler) ResetPassword(c *gin.Context) {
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
func (h *Handler) Logout(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.TokenResponse]
// @Failure      404 {object} httpx.ErrorBody "not a member (indistinguishable from not existing)"
// @Router       /auth/switch-tenant [post]
func (h *Handler) SwitchTenant(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.MeResponse]
// @Failure      401 {object} httpx.ErrorBody
// @Router       /me [get]
func (h *Handler) Me(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.UserSummary]
// @Router       /me [patch]
func (h *Handler) UpdateMe(c *gin.Context) {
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
func (h *Handler) ChangePassword(c *gin.Context) {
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
func (h *Handler) MyPermissions(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.CheckResponse]
// @Router       /authz/check [post]
func (h *Handler) Check(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.MFASetupResponse]
// @Failure      409 {object} httpx.ErrorBody
// @Router       /me/mfa/setup [post]
func (h *Handler) SetupMFA(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.MFAEnableResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Router       /me/mfa/enable [post]
func (h *Handler) EnableMFA(c *gin.Context) {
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
func (h *Handler) DisableMFA(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]auth.SessionDTO]
// @Router       /me/sessions [get]
func (h *Handler) ListMySessions(c *gin.Context) {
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
func (h *Handler) RevokeMySession(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.RevokedCount]
// @Router       /me/sessions [delete]
func (h *Handler) RevokeAllMySessions(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[[]auth.SessionDTO]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/sessions [get]
func (h *Handler) ListUserSessions(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[auth.RevokedCount]
// @Failure      403 {object} httpx.ErrorBody
// @Failure      404 {object} httpx.ErrorBody
// @Router       /users/{id}/sessions [delete]
func (h *Handler) RevokeUserSessions(c *gin.Context) {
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
