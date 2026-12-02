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
// @Description  Email + password + organization code. Returns an access token (JWT, 15 min) and a rotating refresh token (7 days), both scoped to ONE organization. Platform super-admins omit tenant_code to get a platform-scoped token.
// @Tags         Auth
// @Accept       json
// @Produce      json
// @Param        body body LoginRequest true "Credentials"
// @Success      200 {object} httpx.DataResponse[auth.TokenResponse]
// @Failure      400 {object} httpx.ErrorBody
// @Failure      401 {object} httpx.ErrorBody "INVALID_CREDENTIALS or TENANT_SUSPENDED"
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
