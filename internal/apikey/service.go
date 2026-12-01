// Package apikey manages tenant API keys for machine-to-machine access.
// A key carries an explicit permission subset, is shown once, stored only as
// a SHA-256 hash, can expire and can be revoked. Requests made with it are
// audited like user requests (actor_type = api_key).
package apikey

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/auth"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the API key module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	audit.Writer
	CreateAPIKey(ctx context.Context, arg dbgen.CreateAPIKeyParams) (dbgen.ApiKey, error)
	AddAPIKeyPermissions(ctx context.Context, arg dbgen.AddAPIKeyPermissionsParams) error
	ListAPIKeyPermissionCodes(ctx context.Context, apiKeyID uuid.UUID) ([]string, error)
	ListAPIKeys(ctx context.Context, arg dbgen.ListAPIKeysParams) ([]dbgen.ApiKey, error)
	CountAPIKeys(ctx context.Context, tenantID uuid.UUID) (int64, error)
	GetAPIKey(ctx context.Context, arg dbgen.GetAPIKeyParams) (dbgen.ApiKey, error)
	RevokeAPIKey(ctx context.Context, arg dbgen.RevokeAPIKeyParams) (int64, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
}

type KeyCache interface {
	ForgetAPIKey(ctx context.Context, keyHash string)
}

type Service struct {
	repo  Repository
	tx    database.Tx[Repository]
	cache KeyCache
	audit *audit.Recorder
}

func NewService(repo Repository, tx database.Tx[Repository], cache KeyCache, rec *audit.Recorder) *Service {
	return &Service{repo: repo, tx: tx, cache: cache, audit: rec}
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

func toDTO(k dbgen.ApiKey, perms []string) KeyDTO {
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

type CreateInput struct {
	Name          string
	Permissions   []string
	ExpiresInDays int
}

func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*CreatedKeyDTO, error) {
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
	prefix := auth.APIKeyPrefix + security.RandomToken(6)
	secret := prefix + "_" + security.RandomToken(32)

	var out CreatedKeyDTO
	err = s.tx.WithTx(ctx, func(r Repository) error {
		k, err := r.CreateAPIKey(ctx, dbgen.CreateAPIKeyParams{TenantID: p.TenantID, Name: strings.TrimSpace(in.Name), Prefix: prefix,
			KeyHash: security.HashToken(secret), CreatedBy: &p.UserID, ExpiresAt: exp})
		if err != nil {
			return err
		}
		if err := r.AddAPIKeyPermissions(ctx, dbgen.AddAPIKeyPermissionsParams{ApiKeyID: k.ID, Codes: codes}); err != nil {
			return err
		}
		out = CreatedKeyDTO{KeyDTO: toDTO(k, codes), APIKey: secret}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionAPIKeyCreated, TargetType: "api_key",
			TargetID: k.ID.String(), Metadata: map[string]any{"name": k.Name, "permissions": codes, "expires_at": exp}})
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &out, nil
}

func (s *Service) List(ctx context.Context, tenantID uuid.UUID, page httpx.PageQuery) ([]KeyDTO, int64, error) {
	rows, err := s.repo.ListAPIKeys(ctx, dbgen.ListAPIKeysParams{TenantID: tenantID, Lim: page.Lim(), Off: page.Offset()})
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
		out[i] = toDTO(k, perms)
	}
	return out, total, nil
}

func (s *Service) Revoke(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	var hash string
	err := s.tx.WithTx(ctx, func(r Repository) error {
		k, err := r.GetAPIKey(ctx, dbgen.GetAPIKeyParams{TenantID: p.TenantID, ID: id})
		if database.IsNoRows(err) {
			return apperr.NotFound("API key")
		}
		if err != nil {
			return err
		}
		n, err := r.RevokeAPIKey(ctx, dbgen.RevokeAPIKeyParams{TenantID: p.TenantID, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return apperr.Conflict(apperr.CodeConflict, "the API key is already revoked")
		}
		hash = k.KeyHash
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionAPIKeyRevoked, TargetType: "api_key",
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
