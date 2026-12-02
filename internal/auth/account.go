package auth

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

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
func (s *Service) Me(ctx context.Context, p authz.Principal) (*MeResponse, error) {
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
		roles, err := s.repo.ListUserRoles(ctx, dbgen.ListUserRolesParams{TenantID: p.TenantID, UserID: p.UserID})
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
func (s *Service) UpdateProfile(ctx context.Context, p authz.Principal, fullName string) (*UserSummary, error) {
	var out UserSummary
	err := s.tx.WithTx(ctx, func(r Repository) error {
		before, err := r.GetUserByIDForUpdate(ctx, p.UserID)
		if err != nil {
			return err
		}
		u, err := r.UpdateUserProfile(ctx, dbgen.UpdateUserProfileParams{ID: p.UserID, FullName: strings.TrimSpace(fullName)})
		if err != nil {
			return err
		}
		out = userSummary(u)
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserUpdated,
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
func (s *Service) ChangePassword(ctx context.Context, p authz.Principal, current, next string) error {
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
	err = s.tx.WithTx(ctx, func(r Repository) error {
		if err := r.UpdateUserPassword(ctx, dbgen.UpdateUserPasswordParams{ID: u.ID, PasswordHash: hash}); err != nil {
			return err
		}
		ids, err := r.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: u.ID, KeepSessionID: p.SessionID, Reason: &reason})
		if err != nil {
			return err
		}
		revoked = ids
		return s.audit.Record(ctx, r, audit.Entry{TenantID: audit.TenantPtr(p.TenantID), Action: audit.ActionUserPasswordChanged,
			TargetType: "user", TargetID: u.ID.String(), Metadata: map[string]any{"other_sessions_revoked": len(ids)}})
	})
	if err != nil {
		return apperr.Internal(err)
	}
	s.sessions.MarkSessionsRevoked(ctx, revoked...)
	return nil
}
