// Package user manages users as seen by a tenant (identity + membership),
// plus platform-level administration of global user accounts.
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

// RoleGuard checks that the caller may hand out the given roles.
type RoleGuard interface {
	EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error
}

// AuthzCache invalidates cached authorization state.
type AuthzCache interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
	MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID)
}

type Service struct {
	repo   Repository
	tx     database.Tx[Repository]
	hasher *security.Hasher
	roles  RoleGuard
	cache  AuthzCache
	audit  *audit.Recorder
}

func NewService(repo Repository, tx database.Tx[Repository], hasher *security.Hasher, roles RoleGuard, cache AuthzCache, rec *audit.Recorder) *Service {
	return &Service{repo: repo, tx: tx, hasher: hasher, roles: roles, cache: cache, audit: rec}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type UserRole struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name" example:"Manager"`
	IsOwner bool      `json:"is_owner"`
}

// UserDTO is a user as seen inside one organization.
type UserDTO struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email" example:"ravi@example.com"`
	FullName    string     `json:"full_name" example:"Ravi Kumar"`
	Status      string     `json:"status" example:"active"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	JoinedAt    time.Time  `json:"joined_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Roles       []UserRole `json:"roles"`
}

func fromRow(id uuid.UUID, email, name string, last *time.Time, status string, joined, updated time.Time) UserDTO {
	return UserDTO{ID: id, Email: email, FullName: name, Status: status, LastLoginAt: last,
		JoinedAt: joined, UpdatedAt: updated, Roles: []UserRole{}}
}

// ---------------------------------------------------------------------------
// Tenant-scoped operations
// ---------------------------------------------------------------------------

type ListFilter struct {
	Search string
	Status string
	RoleID *uuid.UUID
	Sort   string
	Page   httpx.PageQuery
}

func (s *Service) List(ctx context.Context, tenantID uuid.UUID, f ListFilter) ([]UserDTO, int64, error) {
	search := httpx.LikeEscape(f.Search)
	status := httpx.OptString(f.Status)
	rows, err := s.repo.ListTenantUsers(ctx, dbgen.ListTenantUsersParams{
		TenantID: tenantID, Status: status, Search: search, RoleID: f.RoleID, Sort: f.Sort,
		Lim: f.Page.Lim(), Off: f.Page.Offset(),
	})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountTenantUsers(ctx, dbgen.CountTenantUsersParams{TenantID: tenantID, Status: status, Search: search, RoleID: f.RoleID})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]UserDTO, len(rows))
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		out[i] = fromRow(r.ID, r.Email, r.FullName, r.LastLoginAt, r.Status, r.JoinedAt, r.UpdatedAt)
		ids[i] = r.ID
	}
	if err := s.attachRoles(ctx, s.repo, tenantID, out, ids); err != nil {
		return nil, 0, apperr.Internal(err)
	}
	return out, total, nil
}

// attachRoles loads roles for a page of users in ONE query (no N+1).
func (s *Service) attachRoles(ctx context.Context, r Repository, tenantID uuid.UUID, users []UserDTO, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := r.ListRolesForUsers(ctx, dbgen.ListRolesForUsersParams{TenantID: tenantID, UserIds: ids})
	if err != nil {
		return err
	}
	pos := make(map[uuid.UUID]int, len(users))
	for i, u := range users {
		pos[u.ID] = i
	}
	for _, row := range rows {
		if i, ok := pos[row.UserID]; ok {
			users[i].Roles = append(users[i].Roles, UserRole{ID: row.ID, Name: row.Name, IsOwner: row.IsOwner})
		}
	}
	return nil
}

func (s *Service) Get(ctx context.Context, tenantID, userID uuid.UUID) (*UserDTO, error) {
	return s.get(ctx, s.repo, tenantID, userID)
}

func (s *Service) get(ctx context.Context, r Repository, tenantID, userID uuid.UUID) (*UserDTO, error) {
	row, err := r.GetTenantUser(ctx, dbgen.GetTenantUserParams{TenantID: tenantID, UserID: userID})
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("user") // also for users of other tenants
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	u := fromRow(row.ID, row.Email, row.FullName, row.LastLoginAt, row.Status, row.JoinedAt, row.UpdatedAt)
	out := []UserDTO{u}
	if err := s.attachRoles(ctx, r, tenantID, out, []uuid.UUID{userID}); err != nil {
		return nil, apperr.Internal(err)
	}
	return &out[0], nil
}

type CreateInput struct {
	Email    string
	FullName string
	Password string
	RoleIDs  []uuid.UUID
}

// Create adds a person to the caller's tenant. If no account exists for the
// e-mail, one is created with the given password. If the person already has
// an account (e.g. in another tenant), they are added as a member and keep
// their existing password: this is how one user belongs to several tenants.
func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*UserDTO, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if err := s.roles.EnsureCanAssignRoles(ctx, p, in.RoleIDs); err != nil {
		return nil, err
	}
	existing, err := s.repo.GetUserByEmail(ctx, email)
	exists := err == nil
	if err != nil && !database.IsNoRows(err) {
		return nil, apperr.Internal(err)
	}
	var hash string
	if !exists {
		if problems := security.BasePolicy.Validate(in.Password); len(problems) > 0 {
			return nil, weakPassword(problems)
		}
		if hash, err = s.hasher.Hash(in.Password); err != nil {
			return nil, apperr.Internal(err)
		}
	}
	var out *UserDTO
	err = s.tx.WithTx(ctx, func(r Repository) error {
		u := existing
		if exists {
			if _, err := r.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: p.TenantID, UserID: u.ID}); err == nil {
				return apperr.Conflict("ALREADY_MEMBER", "this person is already a member of the organization")
			} else if !database.IsNoRows(err) {
				return err
			}
		} else {
			var err error
			if u, err = r.CreateUser(ctx, dbgen.CreateUserParams{Email: email, FullName: strings.TrimSpace(in.FullName), PasswordHash: hash}); err != nil {
				return err
			}
		}
		if _, err := r.UpsertMembership(ctx, dbgen.UpsertMembershipParams{TenantID: p.TenantID, UserID: u.ID, CreatedBy: actorPtr(p)}); err != nil {
			return err
		}
		if len(in.RoleIDs) > 0 {
			if err := r.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: p.TenantID, UserID: u.ID, RoleIds: in.RoleIDs, AssignedBy: actorPtr(p)}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionUserCreated,
			TargetType: "user", TargetID: u.ID.String(),
			Metadata: map[string]any{"email": u.Email, "full_name": u.FullName, "role_ids": in.RoleIDs, "existing_account": exists}}); err != nil {
			return err
		}
		var err error
		out, err = s.get(ctx, r, p.TenantID, u.ID)
		return err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	if exists {
		s.cache.Invalidate(ctx, p.TenantID) // a previously removed member may be restored
	}
	return out, nil
}

type UpdateInput struct {
	FullName *string
	Status   *string
}

// Update changes a member's name and/or status in this tenant. E-mail and
// password are deliberately not editable here because the account is shared
// with other tenants; only the user or a platform admin can change them.
func (s *Service) Update(ctx context.Context, p authz.Principal, userID uuid.UUID, in UpdateInput) (*UserDTO, error) {
	var out *UserDTO
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		m, err := r.GetMembershipForUpdate(ctx, dbgen.GetMembershipForUpdateParams{TenantID: p.TenantID, UserID: userID})
		if database.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		u, err := r.GetUserByIDForUpdate(ctx, userID)
		if database.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if in.FullName != nil && strings.TrimSpace(*in.FullName) != u.FullName {
			name := strings.TrimSpace(*in.FullName)
			if _, err := r.UpdateUserProfile(ctx, dbgen.UpdateUserProfileParams{ID: userID, FullName: name}); err != nil {
				return err
			}
			changes["full_name"] = map[string]string{"from": u.FullName, "to": name}
		}
		if in.Status != nil && *in.Status != m.Status {
			if *in.Status == "disabled" {
				if userID == p.UserID {
					return apperr.Conflict(apperr.CodeConflict, "you cannot disable yourself")
				}
				if err := ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
					return err
				}
				reason := "user_disabled"
				revoked, err = r.RevokeTenantUserSessions(ctx, dbgen.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
				if err != nil {
					return err
				}
			}
			if _, err := r.UpdateMembershipStatus(ctx, dbgen.UpdateMembershipStatusParams{TenantID: p.TenantID, UserID: userID, Status: *in.Status}); err != nil {
				return err
			}
			changes["status"] = map[string]string{"from": m.Status, "to": *in.Status}
		}
		if len(changes) > 0 {
			if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionUserUpdated,
				TargetType: "user", TargetID: userID.String(), Metadata: map[string]any{"changes": changes}}); err != nil {
				return err
			}
		}
		out, err = s.get(ctx, r, p.TenantID, userID)
		return err
	})
	if err != nil {
		return nil, mapErr(err)
	}
	if in.Status != nil {
		s.cache.Invalidate(ctx, p.TenantID)
		s.cache.MarkSessionsRevoked(ctx, revoked...)
	}
	return out, nil
}

// Delete soft-deletes the membership: the person loses access to THIS tenant
// (roles removed, sessions revoked) but keeps their account and other
// memberships. History is preserved in the audit log.
func (s *Service) Delete(ctx context.Context, p authz.Principal, userID uuid.UUID) error {
	if userID == p.UserID {
		return apperr.Conflict(apperr.CodeConflict, "you cannot remove yourself")
	}
	var revoked []uuid.UUID
	err := s.tx.WithTx(ctx, func(r Repository) error {
		m, err := r.GetMembershipForUpdate(ctx, dbgen.GetMembershipForUpdateParams{TenantID: p.TenantID, UserID: userID})
		if database.IsNoRows(err) {
			return apperr.NotFound("user")
		}
		if err != nil {
			return err
		}
		if err := ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
			return err
		}
		if err := r.DeleteUserRoles(ctx, dbgen.DeleteUserRolesParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			return err
		}
		if _, err := r.SoftDeleteMembership(ctx, dbgen.SoftDeleteMembershipParams{TenantID: p.TenantID, UserID: userID}); err != nil {
			return err
		}
		reason := "removed_from_tenant"
		revoked, err = r.RevokeTenantUserSessions(ctx, dbgen.RevokeTenantUserSessionsParams{TenantID: &p.TenantID, UserID: userID, Reason: &reason})
		if err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionUserDeleted,
			TargetType: "user", TargetID: userID.String(),
			Metadata: map[string]any{"previous_status": m.Status, "sessions_revoked": len(revoked)}})
	})
	if err != nil {
		return mapErr(err)
	}
	s.cache.Invalidate(ctx, p.TenantID)
	s.cache.MarkSessionsRevoked(ctx, revoked...)
	return nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// ownerChecker is satisfied by every repository that can count owners.
type ownerChecker interface {
	IsOwner(ctx context.Context, arg dbgen.IsOwnerParams) (bool, error)
	CountActiveOwners(ctx context.Context, arg dbgen.CountActiveOwnersParams) (int32, error)
}

func ensureNotLastOwner(ctx context.Context, r ownerChecker, tenantID, userID uuid.UUID) error {
	owner, err := r.IsOwner(ctx, dbgen.IsOwnerParams{TenantID: tenantID, UserID: userID})
	if err != nil || !owner {
		return err
	}
	n, err := r.CountActiveOwners(ctx, dbgen.CountActiveOwnersParams{TenantID: tenantID, ExcludedUserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return apperr.Conflict(apperr.CodeLastOwner, "the organization must keep at least one active owner")
	}
	return nil
}

func weakPassword(problems []string) error {
	return &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeWeakPassword,
		Message: "password does not meet the password policy", Details: map[string]any{"password": problems}}
}

func mapErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if database.IsUniqueViolation(err, "users_email_active_key") {
		return apperr.Conflict("EMAIL_TAKEN", "an account with this e-mail already exists")
	}
	return apperr.Internal(err)
}

func actorPtr(p authz.Principal) *uuid.UUID {
	id := p.UserID
	return &id
}
