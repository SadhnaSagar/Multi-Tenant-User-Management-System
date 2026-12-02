package invitation

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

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
// @Success      201 {object} httpx.DataResponse[invitation.InvitationDTO]
// @Failure      403 {object} httpx.ErrorBody "FORBIDDEN or PRIVILEGE_ESCALATION"
// @Failure      409 {object} httpx.ErrorBody "ALREADY_MEMBER or INVITATION_EXISTS"
// @Router       /invitations [post]
func (h *Handler) Create(c *gin.Context) {
	var req CreateInvitationRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateInput{Email: req.Email, FullName: req.FullName, RoleIDs: req.RoleIDs})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

type listQuery struct {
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
// @Success      200 {object} httpx.PageResponse[invitation.InvitationDTO]
// @Router       /invitations [get]
func (h *Handler) List(c *gin.Context) {
	var q listQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	page := q.PageQuery.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, ListFilter{Status: q.Status, Search: q.Search, Page: page})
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
func (h *Handler) Revoke(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[invitation.InvitationDTO]
// @Failure      404 {object} httpx.ErrorBody
// @Router       /invitations/{id}/resend [post]
func (h *Handler) Resend(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[invitation.ImportReport]
// @Failure      400 {object} httpx.ErrorBody
// @Router       /users/import [post]
func (h *Handler) Import(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[invitation.PreviewDTO]
// @Failure      400 {object} httpx.ErrorBody "invalid/expired"
// @Router       /auth/invitations/{token} [get]
func (h *Handler) Preview(c *gin.Context) {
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
// @Success      200 {object} httpx.DataResponse[invitation.AcceptResult]
// @Failure      400 {object} httpx.ErrorBody "invalid/expired link or WEAK_PASSWORD"
// @Router       /auth/invitations/accept [post]
func (h *Handler) Accept(c *gin.Context) {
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
