// API key controller: manages tenant API keys for machine-to-machine access.
// A key carries an explicit permission subset, is shown once, stored only as
// a SHA-256 hash, can expire and can be revoked. Requests made with it are
// audited like user requests (actor_type = api_key).

package controller

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/middleware"
	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
)

type APIKeyController struct{ svc *APIKeyService }

func NewAPIKeyController(svc *APIKeyService) *APIKeyController { return &APIKeyController{svc: svc} }

type CreateAPIKeyRequest struct {
	Name          string   `json:"name" binding:"required,min=2,max=100" example:"CRM sync"`
	Permissions   []string `json:"permissions" binding:"required,min=1,max=50,dive,max=50" example:"user:read,user:create"`
	ExpiresInDays int      `json:"expires_in_days" binding:"omitempty,gte=1,lte=730" example:"90"`
}

// Create godoc
// @Summary      Create an API key
// @Description  The secret is returned ONCE. Use it as header "X-API-Key: <key>" (or "Authorization: ApiKey <key>"). You can only grant permissions you hold. API keys cannot manage API keys or call /me endpoints.
// @Tags         API keys
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        Idempotency-Key header string false "Makes retries safe"
// @Param        body body CreateAPIKeyRequest true "Key"
// @Success      201 {object} httpx.DataResponse[controller.CreatedKeyDTO]
// @Failure      403 {object} httpx.ErrorBody "PRIVILEGE_ESCALATION"
// @Router       /api-keys [post]
func (h *APIKeyController) Create(c *gin.Context) {
	var req CreateAPIKeyRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		httpx.Fail(c, err)
		return
	}
	res, err := h.svc.Create(c.Request.Context(), authz.MustPrincipal(c), CreateAPIKeyInput{Name: req.Name, Permissions: req.Permissions, ExpiresInDays: req.ExpiresInDays})
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	httpx.Created(c, res)
}

// List godoc
// @Summary      List API keys
// @Tags         API keys
// @Produce      json
// @Security     BearerAuth
// @Param        page  query int false "Page"
// @Param        limit query int false "Page size"
// @Success      200 {object} httpx.PageResponse[controller.KeyDTO]
// @Router       /api-keys [get]
func (h *APIKeyController) List(c *gin.Context) {
	var q httpx.PageQuery
	if err := httpx.BindQuery(c, &q); err != nil {
		httpx.Fail(c, err)
		return
	}
	q = q.Normalize()
	items, total, err := h.svc.List(c.Request.Context(), authz.MustPrincipal(c).TenantID, q)
	if err != nil {
		httpx.Fail(c, err)
		return
	}
	c.JSON(http.StatusOK, httpx.NewPage(items, q, total))
}

// Revoke godoc
// @Summary      Revoke an API key
// @Description  Takes effect immediately.
// @Tags         API keys
// @Security     BearerAuth
// @Param        id path string true "API key id"
// @Success      204
// @Failure      404 {object} httpx.ErrorBody
// @Router       /api-keys/{id} [delete]
func (h *APIKeyController) Revoke(c *gin.Context) {
	id, err := httpx.ParamUUID(c, "id", "API key")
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

type KeyCache interface {
	ForgetAPIKey(ctx context.Context, keyHash string)
}

type APIKeyService struct {
	repo  APIKeyStore
	tx    model.Tx[APIKeyStore]
	cache KeyCache
	audit *Recorder
}

func NewAPIKeyService(repo APIKeyStore, tx model.Tx[APIKeyStore], cache KeyCache, rec *Recorder) *APIKeyService {
	return &APIKeyService{repo: repo, tx: tx, cache: cache, audit: rec}
}

type KeyDTO struct {
	ID          uuid.UUID  `json:"id"`
	Name        string     `json:"name" example:"CRM sync"`
	Prefix      string     `json:"prefix" example:"umk_3fA9xQ2b"`
	Permissions []string   `json:"permissions" example:"user:read,user:create"`
	Status      string     `json:"status" example:"active"`
	CreatedBy   *uuid.UUID `json:"created_by,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// CreatedKeyDTO includes the secret, which is shown exactly once.
type CreatedKeyDTO struct {
	KeyDTO
	APIKey string `json:"api_key" example:"umk_3fA9xQ2b_Zk1...secret"`
}

func apiKeyToDTO(k model.ApiKey, perms []string) KeyDTO {
	st := "active"
	switch {
	case k.RevokedAt != nil:
		st = "revoked"
	case k.ExpiresAt != nil && k.ExpiresAt.Before(time.Now()):
		st = "expired"
	}
	return KeyDTO{ID: k.ID, Name: k.Name, Prefix: k.Prefix, Permissions: perms, Status: st, CreatedBy: k.CreatedBy,
		ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt, CreatedAt: k.CreatedAt}
}

type CreateAPIKeyInput struct {
	Name          string
	Permissions   []string
	ExpiresInDays int
}

func (s *APIKeyService) Create(ctx context.Context, p authz.Principal, in CreateAPIKeyInput) (*CreatedKeyDTO, error) {
	codes := authz.Dedupe(in.Permissions)
	if len(codes) == 0 {
		return nil, apperr.Invalid("an API key needs at least one permission")
	}
	n, err := s.repo.CountPermissionsByCodes(ctx, codes)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if int(n) != len(codes) {
		return nil, apperr.Invalid("one or more permission codes do not exist; see GET /permissions")
	}
	if err := authz.EnsureCanGrant(p, codes); err != nil {
		return nil, err
	}
	var exp *time.Time
	if in.ExpiresInDays > 0 {
		t := time.Now().Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)
		exp = &t
	}
	prefix := middleware.APIKeyPrefix + security.RandomToken(6)
	secret := prefix + "_" + security.RandomToken(32)

	var out CreatedKeyDTO
	err = s.tx.WithTx(ctx, func(r APIKeyStore) error {
		k, err := r.CreateAPIKey(ctx, model.CreateAPIKeyParams{TenantID: p.TenantID, Name: strings.TrimSpace(in.Name), Prefix: prefix,
			KeyHash: security.HashToken(secret), CreatedBy: &p.UserID, ExpiresAt: exp})
		if err != nil {
			return err
		}
		if err := r.AddAPIKeyPermissions(ctx, model.AddAPIKeyPermissionsParams{ApiKeyID: k.ID, Codes: codes}); err != nil {
			return err
		}
		out = CreatedKeyDTO{KeyDTO: apiKeyToDTO(k, codes), APIKey: secret}
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionAPIKeyCreated, TargetType: "api_key",
			TargetID: k.ID.String(), Metadata: map[string]any{"name": k.Name, "permissions": codes, "expires_at": exp}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &out, nil
}

func (s *APIKeyService) List(ctx context.Context, tenantID uuid.UUID, page httpx.PageQuery) ([]KeyDTO, int64, error) {
	rows, err := s.repo.ListAPIKeys(ctx, model.ListAPIKeysParams{TenantID: tenantID, Lim: page.Lim(), Off: page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountAPIKeys(ctx, tenantID)
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]KeyDTO, len(rows))
	for i, k := range rows {
		perms, err := s.repo.ListAPIKeyPermissionCodes(ctx, k.ID)
		if err != nil {
			return nil, 0, apperr.Internal(err)
		}
		out[i] = apiKeyToDTO(k, perms)
	}
	return out, total, nil
}

func (s *APIKeyService) Revoke(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	var hash string
	err := s.tx.WithTx(ctx, func(r APIKeyStore) error {
		k, err := r.GetAPIKey(ctx, model.GetAPIKeyParams{TenantID: p.TenantID, ID: id})
		if model.IsNoRows(err) {
			return apperr.NotFound("API key")
		}
		if err != nil {
			return err
		}
		n, err := r.RevokeAPIKey(ctx, model.RevokeAPIKeyParams{TenantID: p.TenantID, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Conflict(apperr.CodeConflict, "the API key is already revoked")
		}
		hash = k.KeyHash
		return s.audit.Record(ctx, r, Entry{TenantID: &p.TenantID, Action: ActionAPIKeyRevoked, TargetType: "api_key",
			TargetID: id.String(), Metadata: map[string]any{"name": k.Name}})
	})
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	s.cache.ForgetAPIKey(ctx, hash)
	return nil
}

// APIKeyStore lists the model (database) functions this controller uses.
// model.Queries (generated by sqlc) implements it, both on the connection
// pool and inside transactions (see model.Tx). Unit tests use in-memory fakes.
type APIKeyStore interface {
	Writer

	CreateAPIKey(ctx context.Context, arg model.CreateAPIKeyParams) (model.ApiKey, error)
	AddAPIKeyPermissions(ctx context.Context, arg model.AddAPIKeyPermissionsParams) error
	ListAPIKeyPermissionCodes(ctx context.Context, apiKeyID uuid.UUID) ([]string, error)
	ListAPIKeys(ctx context.Context, arg model.ListAPIKeysParams) ([]model.ApiKey, error)
	CountAPIKeys(ctx context.Context, tenantID uuid.UUID) (int64, error)
	GetAPIKey(ctx context.Context, arg model.GetAPIKeyParams) (model.ApiKey, error)
	RevokeAPIKey(ctx context.Context, arg model.RevokeAPIKeyParams) (int64, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
}

// Compile-time check that model.Queries implements the interface.
var _ APIKeyStore = (*model.Queries)(nil)
