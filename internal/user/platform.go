package user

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

// AccountDTO is a global account as seen by a platform administrator.
type AccountDTO struct {
	ID              uuid.UUID        `json:"id"`
	Email           string           `json:"email"`
	FullName        string           `json:"full_name"`
	Status          string           `json:"status" example:"active"`
	IsPlatformAdmin bool             `json:"is_platform_admin"`
	MFAEnabled      bool             `json:"mfa_enabled"`
	LockedUntil     *time.Time       `json:"locked_until,omitempty"`
	LastLoginAt     *time.Time       `json:"last_login_at,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
	Memberships     []MembershipInfo `json:"memberships,omitempty"`
	Version         string           `json:"version"`
}

type MembershipInfo struct {
	TenantID uuid.UUID `json:"tenant_id"`
	Name     string    `json:"name"`
	Code     string    `json:"code"`
	Status   string    `json:"status"`
}

func toAccount(u dbgen.User) AccountDTO {
	return AccountDTO{ID: u.ID, Email: u.Email, FullName: u.FullName, Status: u.Status, IsPlatformAdmin: u.IsPlatformAdmin,
		MFAEnabled: u.MfaEnabled, LockedUntil: u.LockedUntil, LastLoginAt: u.LastLoginAt, CreatedAt: u.CreatedAt,
		Version: httpx.VersionTag(u.Version)}
}

func (s *Service) PlatformList(ctx context.Context, search string, page httpx.PageQuery) ([]AccountDTO, int64, error) {
	q := httpx.LikeEscape(search)
	rows, err := s.repo.ListPlatformUsers(ctx, dbgen.ListPlatformUsersParams{Search: q, Lim: page.Lim(), Off: page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountPlatformUsers(ctx, q)
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]AccountDTO, len(rows))
	for i, u := range rows {
		out[i] = toAccount(u)
	}
	return out, total, nil
}

func (s *Service) PlatformGet(ctx context.Context, id uuid.UUID) (*AccountDTO, error) {
	u, err := s.repo.GetUserByID(ctx, id)
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("user")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	a := toAccount(u)
	ms, err := s.repo.ListUserTenants(ctx, id)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	for _, m := range ms {
		a.Memberships = append(a.Memberships, MembershipInfo{TenantID: m.ID, Name: m.Name, Code: m.Code, Status: m.MembershipStatus})
	}
	return &a, nil
}

type PlatformUpdateInput struct {
	Email    *string
	FullName *string
	Status   *string
	IfMatch  string
}

// PlatformUpdate changes global account fields (e-mail, name, status).
// Disabling an account signs it out everywhere.
func (s *Service) PlatformUpdate(ctx context.Context, p authz.Principal, id uuid.UUID, in PlatformUpdateInput) (*AccountDTO, error) {
	var out AccountDTO
	var revoked []uuid.UUID
	var tenants []dbgen.ListUserTenantsRow
	err := s.tx.WithTx(ctx, func(r Repository) error {
		u, err := r.GetUserByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(u.Version) {
			return apperr.VersionMismatch()
		}
		email, name, status := u.Email, u.FullName, u.Status
		if in.Email != nil {
			email = strings.ToLower(strings.TrimSpace(*in.Email))
		}
		if in.FullName != nil {
			name = strings.TrimSpace(*in.FullName)
		}
		if in.Status != nil {
			status = *in.Status
		}
		if status == "disabled" && id == p.UserID {
			return apperr.Conflict(apperr.CodeConflict, "you cannot disable your own account")
		}
		updated, err := r.UpdateUserByPlatform(ctx, dbgen.UpdateUserByPlatformParams{ID: id, Email: email, FullName: name, Status: status})
		if err != nil {
			return err
		}
		if status == "disabled" && u.Status != "disabled" {
			reason := "account_disabled"
			if revoked, err = r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: id, KeepSessionID: uuid.Nil, Reason: &reason}); err != nil {
				return err
			}
		}
		if tenants, err = r.ListUserTenants(ctx, id); err != nil {
			return err
		}
		out = toAccount(updated)
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionUserUpdated, TargetType: "user", TargetID: id.String(),
			Metadata: map[string]any{"platform": true, "changes": map[string]any{
				"email": [2]string{u.Email, email}, "full_name": [2]string{u.FullName, name}, "status": [2]string{u.Status, status}}}})
	})
	if err != nil {
		return nil, mapErr(err)
	}
	for _, t := range tenants {
		s.cache.Invalidate(ctx, t.ID)
	}
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return &out, nil
}

// PlatformSetPassword lets a super-admin set a user's password (e.g. support case).
func (s *Service) PlatformSetPassword(ctx context.Context, p authz.Principal, id uuid.UUID, password string) error {
	u, err := s.repo.GetUserByID(ctx, id)
	if database.IsNoRows(err) {
		return apperr.NotFound("user")
	}
	if err != nil {
		return apperr.Internal(err)
	}
	row, err := s.repo.GetStrictestPasswordPolicy(ctx, id)
	if err != nil {
		return apperr.Internal(err)
	}
	policy := security.BasePolicy.Merge(security.PasswordPolicy{MinLength: int(row.MinLength), RequireUpper: row.RequireUpper,
		RequireLower: row.RequireLower, RequireNumber: row.RequireNumber, RequireSymbol: row.RequireSymbol})
	if problems := policy.Validate(password); len(problems) > 0 {
		return weakPassword(problems)
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return apperr.Internal(err)
	}
	var revoked []uuid.UUID
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.UpdateUserPassword(ctx, dbgen.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		reason := "password_set_by_admin"
		if revoked, err = r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: uuid.Nil, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionUserPasswordChanged, TargetType: "user", TargetID: u.ID.String(),
			Metadata: map[string]any{"by_platform_admin": true}})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return nil
}

// PlatformUnlock clears a brute-force lockout.
func (s *Service) PlatformUnlock(ctx context.Context, id uuid.UUID) error {
	return s.tx.WithTx(ctx, func(r Repository) error {
		if _, err := r.GetUserByID(ctx, id); err != nil {
			if database.IsNoRows(err) {
				return apperr.NotFound("user")
			}
			return apperr.Internal(err)
		}
		if err := r.UnlockUser(ctx, id); err != nil {
			return apperr.Internal(err)
		}
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionUserUnlocked, TargetType: "user", TargetID: id.String()})
	})
}

// PlatformDelete globally soft-deletes an account: every membership stops
// working and every session is revoked.
func (s *Service) PlatformDelete(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	if id == p.UserID {
		return apperr.Conflict(apperr.CodeConflict, "you cannot delete your own account")
	}
	var revoked []uuid.UUID
	var tenants []dbgen.ListUserTenantsRow
	err := s.tx.WithTx(ctx, func(r Repository) error {
		u, err := r.GetUserByIDForUpdate(ctx, id)
		if database.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		if tenants, err = r.ListUserTenants(ctx, id); err != nil {
			return err
		}
		if err := r.SoftDeleteUser(ctx, id); err != nil {
			return err
		}
		reason := "account_deleted"
		if revoked, err = r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: id, KeepSessionID: uuid.Nil, Reason: &reason}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{Action: audit.ActionUserGlobalDeleted, TargetType: "user", TargetID: id.String(),
			Metadata: map[string]any{"email": u.Email, "memberships": len(tenants)}})
	})
	if err != nil {
		return mapErr(err)
	}
	for _, t := range tenants {
		s.cache.Invalidate(ctx, t.ID)
	}
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return nil
}
