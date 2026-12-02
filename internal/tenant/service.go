// Package tenant manages organizations: platform-level administration
// (create with owner, rename, suspend/activate) and each organization's
// own profile.
package tenant

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

type AuthzCache interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
}

type Service struct {
	repo   Repository
	tx     database.Tx[Repository]
	hasher *security.Hasher
	cache  AuthzCache
	audit  *audit.Recorder
}

func NewService(repo Repository, tx database.Tx[Repository], hasher *security.Hasher, cache AuthzCache, rec *audit.Recorder) *Service {
	return &Service{repo: repo, tx: tx, hasher: hasher, cache: cache, audit: rec}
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

func toDTO(t dbgen.Tenant) TenantDTO {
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

type CreateInput struct {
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
func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*CreateResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Owner.Email))
	code := strings.ToLower(strings.TrimSpace(in.Code))

	existing, uerr := s.repo.GetUserByEmail(ctx, email)
	exists := uerr == nil
	if uerr != nil && !database.IsNoRows(uerr) {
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
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.CreateTenant(ctx, dbgen.CreateTenantParams{Name: strings.TrimSpace(in.Name), Code: code})
		if err != nil {
			return err
		}
		owner, err := r.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: t.ID, Name: "Owner",
			Description: "Full access. Protected: cannot be deleted or restricted.", IsOwner: true})
		if err != nil {
			return err
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionTenantCreated, TargetType: "tenant",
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
			u, err := r.CreateUser(ctx, dbgen.CreateUserParams{Email: email, FullName: name, PasswordHash: hash})
			if err != nil {
				return err
			}
			ownerID, res.OwnerSetup = u.ID, "created"
			if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionUserCreated, TargetType: "user",
				TargetID: u.ID.String(), Metadata: map[string]any{"email": email, "as_owner": true}}); err != nil {
				return err
			}
		}
		if _, err := r.UpsertMembership(ctx, dbgen.UpsertMembershipParams{TenantID: t.ID, UserID: ownerID, CreatedBy: &p.UserID}); err != nil {
			return err
		}
		if err := r.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: t.ID, UserID: ownerID, RoleIds: []uuid.UUID{owner.ID}, AssignedBy: &p.UserID}); err != nil {
			return err
		}
		res.OwnerUserID = &ownerID
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &t.ID, Action: audit.ActionRoleAssignmentChanged, TargetType: "user",
			TargetID: ownerID.String(), Metadata: map[string]any{"added_role_ids": []uuid.UUID{owner.ID}, "reason": "initial_owner"}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return res, nil
}

type ListFilter struct {
	Status string
	Search string
	Page   httpx.PageQuery
}

func (s *Service) List(ctx context.Context, f ListFilter) ([]TenantDTO, int64, error) {
	st, q := httpx.OptString(f.Status), httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListTenants(ctx, dbgen.ListTenantsParams{Status: st, Search: q, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountTenants(ctx, dbgen.CountTenantsParams{Status: st, Search: q})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]TenantDTO, len(rows))
	for i, t := range rows {
		out[i] = toDTO(t)
	}
	return out, total, nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (*TenantDTO, error) {
	t, err := s.repo.GetTenantByID(ctx, id)
	if database.IsNoRows(err) {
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
func (s *Service) SetStatus(ctx context.Context, id uuid.UUID, status string) (*TenantDTO, error) {
	var out TenantDTO
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
			return apperr.NotFound("organization")
		}
		if err != nil {
			return err
		}
		if t.Status == status {
			out = toDTO(t)
			return nil
		}
		updated, err := r.UpdateTenantStatus(ctx, dbgen.UpdateTenantStatusParams{ID: id, Status: status})
		if err != nil {
			return err
		}
		action := audit.ActionTenantActivated
		if status == "suspended" {
			action = audit.ActionTenantSuspended
			reason := "tenant_suspended"
			if revoked, err = r.RevokeTenantSessions(ctx, dbgen.RevokeTenantSessionsParams{TenantID: &id, Reason: &reason}); err != nil {
				return err
			}
		}
		out = toDTO(updated)
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &id, Action: action, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"sessions_revoked": len(revoked)}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	s.cache.Invalidate(ctx, id)
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return &out, nil
}

// ---------------------------------------------------------------------------
// Updates (platform: name; tenant: name + security settings)
// ---------------------------------------------------------------------------

// Rename changes an organization's display name.
func (s *Service) Rename(ctx context.Context, id uuid.UUID, name string, platform bool) (*TenantDTO, error) {
	var out TenantDTO
	err := s.tx.WithTx(ctx, func(r Repository) error {
		t, err := r.GetTenantByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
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
		updated, err := r.UpdateTenantName(ctx, dbgen.UpdateTenantNameParams{ID: id, Name: name})
		if err != nil {
			return err
		}
		out = toDTO(updated)
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &id, Action: audit.ActionTenantUpdated, TargetType: "tenant", TargetID: id.String(),
			Metadata: map[string]any{"platform": platform, "changes": map[string]any{"name": map[string]string{"from": t.Name, "to": name}}}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	return &out, nil
}

func mapErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if database.IsUniqueViolation(err, "tenants_code_key") {
		return apperr.Conflict("TENANT_CODE_TAKEN", "an organization with this code already exists")
	}
	return apperr.Internal(err)
}
