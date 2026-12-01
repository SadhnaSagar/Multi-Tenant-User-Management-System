// Package role manages tenant-specific roles, their permissions (RBAC),
// the role x permission matrix and user-role assignments.
package role

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Repository is the role module's persistence port (implemented by sqlc's dbgen.Queries).
type Repository interface {
	audit.Writer
	ListPermissions(ctx context.Context) ([]dbgen.Permission, error)
	CountPermissionsByCodes(ctx context.Context, codes []string) (int32, error)
	CreateRole(ctx context.Context, arg dbgen.CreateRoleParams) (dbgen.Role, error)
	GetRole(ctx context.Context, arg dbgen.GetRoleParams) (dbgen.Role, error)
	GetRoleForUpdate(ctx context.Context, arg dbgen.GetRoleForUpdateParams) (dbgen.Role, error)
	ListRoles(ctx context.Context, arg dbgen.ListRolesParams) ([]dbgen.ListRolesRow, error)
	CountRoles(ctx context.Context, arg dbgen.CountRolesParams) (int64, error)
	CountRoleUsers(ctx context.Context, arg dbgen.CountRoleUsersParams) (int32, error)
	UpdateRole(ctx context.Context, arg dbgen.UpdateRoleParams) (dbgen.Role, error)
	BumpRoleVersion(ctx context.Context, arg dbgen.BumpRoleVersionParams) error
	DeleteRole(ctx context.Context, arg dbgen.DeleteRoleParams) (int64, error)
	CountRolesInTenant(ctx context.Context, arg dbgen.CountRolesInTenantParams) (int32, error)
	ListRolePermissionCodes(ctx context.Context, roleID uuid.UUID) ([]string, error)
	ListTenantRolePermissions(ctx context.Context, tenantID uuid.UUID) ([]dbgen.ListTenantRolePermissionsRow, error)
	ListPermissionCodesForRoles(ctx context.Context, arg dbgen.ListPermissionCodesForRolesParams) ([]string, error)
	DeleteRolePermissions(ctx context.Context, roleID uuid.UUID) error
	AddRolePermissions(ctx context.Context, arg dbgen.AddRolePermissionsParams) error
	ListUserRoles(ctx context.Context, arg dbgen.ListUserRolesParams) ([]dbgen.Role, error)
	AddUserRoles(ctx context.Context, arg dbgen.AddUserRolesParams) error
	RemoveUserRole(ctx context.Context, arg dbgen.RemoveUserRoleParams) (int64, error)
	CountActiveOwners(ctx context.Context, arg dbgen.CountActiveOwnersParams) (int32, error)
	GetMembership(ctx context.Context, arg dbgen.GetMembershipParams) (dbgen.TenantMembership, error)
}

// Invalidator drops cached authorization decisions of a tenant.
type Invalidator interface {
	Invalidate(ctx context.Context, tenantID uuid.UUID)
}

type Service struct {
	repo  Repository
	tx    database.Tx[Repository]
	authz Invalidator
	audit *audit.Recorder
}

func NewService(repo Repository, tx database.Tx[Repository], inv Invalidator, rec *audit.Recorder) *Service {
	return &Service{repo: repo, tx: tx, authz: inv, audit: rec}
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

type PermissionDTO struct {
	Code        string `json:"code" example:"user:create"`
	Resource    string `json:"resource" example:"user"`
	Action      string `json:"action" example:"create"`
	Description string `json:"description" example:"Create users in the organization"`
}

type RoleDTO struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name" example:"Manager"`
	Description string    `json:"description" example:"Can manage users but not delete them"`
	IsOwner     bool      `json:"is_owner"`
	UserCount   int32     `json:"user_count" example:"4"`
	Permissions []string  `json:"permissions,omitempty" example:"user:create,user:read,user:update"`
	Version     int32     `json:"version" example:"3"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ResourceGroup struct {
	Resource string          `json:"resource" example:"user"`
	Actions  []PermissionDTO `json:"actions"`
}

type MatrixRole struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	IsOwner     bool      `json:"is_owner"`
	Permissions []string  `json:"permissions"`
}

// Matrix is the role x permission table (rows = roles, columns = permissions).
type Matrix struct {
	Resources []ResourceGroup `json:"resources"`
	Roles     []MatrixRole    `json:"roles"`
}

// ---------------------------------------------------------------------------
// Permissions catalogue
// ---------------------------------------------------------------------------

func (s *Service) ListPermissions(ctx context.Context) ([]PermissionDTO, error) {
	ps, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	out := make([]PermissionDTO, len(ps))
	for i, p := range ps {
		out[i] = PermissionDTO{Code: p.Code, Resource: p.Resource, Action: p.Action, Description: p.Description}
	}
	return out, nil
}

func (s *Service) allCodes(ctx context.Context) ([]string, error) {
	ps, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Code
	}
	return out, nil
}

func (s *Service) validateCodes(ctx context.Context, codes []string) ([]string, error) {
	codes = authz.Dedupe(codes)
	if len(codes) == 0 {
		return codes, nil
	}
	n, err := s.repo.CountPermissionsByCodes(ctx, codes)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if int(n) != len(codes) {
		return nil, apperr.Invalid("one or more permission codes do not exist; see GET /permissions")
	}
	return codes, nil
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

type ListFilter struct {
	Search string
	Page   httpx.PageQuery
}

func (s *Service) List(ctx context.Context, tenantID uuid.UUID, f ListFilter) ([]RoleDTO, int64, error) {
	search := httpx.LikeEscape(f.Search)
	rows, err := s.repo.ListRoles(ctx, dbgen.ListRolesParams{TenantID: tenantID, Search: search, Lim: f.Page.Lim(), Off: f.Page.Offset()})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	total, err := s.repo.CountRoles(ctx, dbgen.CountRolesParams{TenantID: tenantID, Search: search})
	if err != nil {
		return nil, 0, apperr.Internal(err)
	}
	out := make([]RoleDTO, len(rows))
	for i, r := range rows {
		out[i] = RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, UserCount: r.UserCount,
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	}
	return out, total, nil
}

func (s *Service) Get(ctx context.Context, tenantID, id uuid.UUID) (*RoleDTO, error) {
	r, err := s.repo.GetRole(ctx, dbgen.GetRoleParams{TenantID: tenantID, ID: id})
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("role") // includes roles of other tenants
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return s.detail(ctx, s.repo, r)
}

func (s *Service) detail(ctx context.Context, repo Repository, r dbgen.Role) (*RoleDTO, error) {
	var codes []string
	var err error
	if r.IsOwner {
		codes, err = s.allCodes(ctx)
	} else {
		codes, err = repo.ListRolePermissionCodes(ctx, r.ID)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	n, err := repo.CountRoleUsers(ctx, dbgen.CountRoleUsersParams{TenantID: r.TenantID, RoleID: r.ID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return &RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, UserCount: n,
		Permissions: codes, Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}, nil
}

type CreateInput struct {
	Name        string
	Description string
	Permissions []string
}

func (s *Service) Create(ctx context.Context, p authz.Principal, in CreateInput) (*RoleDTO, error) {
	codes, err := s.validateCodes(ctx, in.Permissions)
	if err != nil {
		return nil, err
	}
	if err := authz.EnsureCanGrant(p, codes); err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r Repository) error {
		role, err := r.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: p.TenantID, Name: strings.TrimSpace(in.Name),
			Description: strings.TrimSpace(in.Description)})
		if err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, dbgen.AddRolePermissionsParams{RoleID: role.ID, Codes: codes}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRoleCreated,
			TargetType: "role", TargetID: role.ID.String(),
			Metadata: map[string]any{"name": role.Name, "permissions": codes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

type UpdateInput struct {
	Name        *string
	Description *string
	IfMatch     string // optional ETag
}

func (s *Service) Update(ctx context.Context, p authz.Principal, id uuid.UUID, in UpdateInput) (*RoleDTO, error) {
	var out *RoleDTO
	err := s.tx.WithTx(ctx, func(r Repository) error {
		role, err := r.GetRoleForUpdate(ctx, dbgen.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if database.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if in.IfMatch != "" && in.IfMatch != httpx.VersionTag(role.Version) {
			return apperr.VersionMismatch()
		}
		name, desc := role.Name, role.Description
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
		}
		if in.Description != nil {
			desc = strings.TrimSpace(*in.Description)
		}
		updated, err := r.UpdateRole(ctx, dbgen.UpdateRoleParams{TenantID: p.TenantID, ID: id, Name: name, Description: desc})
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if name != role.Name {
			changes["name"] = map[string]string{"from": role.Name, "to": name}
		}
		if desc != role.Description {
			changes["description"] = map[string]string{"from": role.Description, "to": desc}
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRoleUpdated,
			TargetType: "role", TargetID: id.String(), Metadata: map[string]any{"changes": changes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, updated)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

// SetPermissions replaces a role's permissions. The caller must hold every
// permission being added or removed.
func (s *Service) SetPermissions(ctx context.Context, p authz.Principal, id uuid.UUID, codes []string, ifMatch string) (*RoleDTO, error) {
	codes, err := s.validateCodes(ctx, codes)
	if err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r Repository) error {
		role, err := r.GetRoleForUpdate(ctx, dbgen.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if database.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if role.IsOwner {
			return apperr.Conflict(apperr.CodeOwnerRoleProtected, "the Owner role always has every permission")
		}
		if ifMatch != "" && ifMatch != httpx.VersionTag(role.Version) {
			return apperr.VersionMismatch()
		}
		current, err := r.ListRolePermissionCodes(ctx, id)
		if err != nil {
			return err
		}
		added, removed := authz.Diff(current, codes)
		if err := authz.EnsureCanGrant(p, append(append([]string{}, added...), removed...)); err != nil {
			return err
		}
		if err := r.DeleteRolePermissions(ctx, id); err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, dbgen.AddRolePermissionsParams{RoleID: id, Codes: codes}); err != nil {
				return err
			}
		}
		if err := r.BumpRoleVersion(ctx, dbgen.BumpRoleVersionParams{TenantID: p.TenantID, ID: id}); err != nil {
			return err
		}
		role.Version++
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRolePermissionsChanged,
			TargetType: "role", TargetID: id.String(),
			Metadata: map[string]any{"name": role.Name, "added": added, "removed": removed}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return out, nil
}

func (s *Service) Delete(ctx context.Context, p authz.Principal, id uuid.UUID) error {
	err := s.tx.WithTx(ctx, func(r Repository) error {
		role, err := r.GetRoleForUpdate(ctx, dbgen.GetRoleForUpdateParams{TenantID: p.TenantID, ID: id})
		if database.IsNoRows(err) {
			return apperr.NotFound("role")
		}
		if err != nil {
			return err
		}
		if role.IsOwner {
			return apperr.Conflict(apperr.CodeOwnerRoleProtected, "the Owner role cannot be deleted")
		}
		codes, err := r.ListRolePermissionCodes(ctx, id)
		if err != nil {
			return err
		}
		if err := authz.EnsureCanGrant(p, codes); err != nil {
			return err
		}
		users, err := r.CountRoleUsers(ctx, dbgen.CountRoleUsersParams{TenantID: p.TenantID, RoleID: id})
		if err != nil {
			return err
		}
		if _, err := r.DeleteRole(ctx, dbgen.DeleteRoleParams{TenantID: p.TenantID, ID: id}); err != nil {
			return err
		}
		return s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRoleDeleted,
			TargetType: "role", TargetID: id.String(),
			Metadata: map[string]any{"name": role.Name, "permissions": codes, "affected_users": users}})
	})
	if err != nil {
		return mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return nil
}

// Clone copies a role and its permissions under a new name.
func (s *Service) Clone(ctx context.Context, p authz.Principal, id uuid.UUID, name string) (*RoleDTO, error) {
	src, err := s.repo.GetRole(ctx, dbgen.GetRoleParams{TenantID: p.TenantID, ID: id})
	if database.IsNoRows(err) {
		return nil, apperr.NotFound("role")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	var codes []string
	if src.IsOwner {
		codes, err = s.allCodes(ctx)
	} else {
		codes, err = s.repo.ListRolePermissionCodes(ctx, id)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if err := authz.EnsureCanGrant(p, codes); err != nil {
		return nil, err
	}
	var out *RoleDTO
	err = s.tx.WithTx(ctx, func(r Repository) error {
		role, err := r.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: p.TenantID, Name: strings.TrimSpace(name),
			Description: src.Description})
		if err != nil {
			return err
		}
		if len(codes) > 0 {
			if err := r.AddRolePermissions(ctx, dbgen.AddRolePermissionsParams{RoleID: role.ID, Codes: codes}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRoleCloned,
			TargetType: "role", TargetID: role.ID.String(),
			Metadata: map[string]any{"source_role_id": id, "source_name": src.Name, "name": role.Name, "permissions": codes}}); err != nil {
			return err
		}
		out, err = s.detail(ctx, r, role)
		return err
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	return out, nil
}

// Matrix returns every role of the tenant against the full permission catalogue.
func (s *Service) Matrix(ctx context.Context, tenantID uuid.UUID) (*Matrix, error) {
	perms, err := s.repo.ListPermissions(ctx)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	roles, err := s.repo.ListRoles(ctx, dbgen.ListRolesParams{TenantID: tenantID, Lim: 1000, Off: 0})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	pairs, err := s.repo.ListTenantRolePermissions(ctx, tenantID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	byRole := map[uuid.UUID][]string{}
	for _, pr := range pairs {
		byRole[pr.RoleID] = append(byRole[pr.RoleID], pr.Code)
	}
	all := make([]string, len(perms))
	groups := []ResourceGroup{}
	idx := map[string]int{}
	for i, p := range perms {
		all[i] = p.Code
		g, ok := idx[p.Resource]
		if !ok {
			g = len(groups)
			idx[p.Resource] = g
			groups = append(groups, ResourceGroup{Resource: p.Resource})
		}
		groups[g].Actions = append(groups[g].Actions, PermissionDTO{Code: p.Code, Resource: p.Resource, Action: p.Action, Description: p.Description})
	}
	m := &Matrix{Resources: groups, Roles: make([]MatrixRole, len(roles))}
	for i, r := range roles {
		codes := byRole[r.ID]
		if r.IsOwner {
			codes = all
		}
		if codes == nil {
			codes = []string{}
		}
		sort.Strings(codes)
		m.Roles[i] = MatrixRole{ID: r.ID, Name: r.Name, IsOwner: r.IsOwner, Permissions: codes}
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Assignments
// ---------------------------------------------------------------------------

func toSummaries(rs []dbgen.Role) []RoleDTO {
	out := make([]RoleDTO, len(rs))
	for i, r := range rs {
		out[i] = RoleDTO{ID: r.ID, Name: r.Name, Description: r.Description, IsOwner: r.IsOwner, Version: r.Version,
			CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	}
	return out
}

func (s *Service) ensureMember(ctx context.Context, r Repository, tenantID, userID uuid.UUID) error {
	_, err := r.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: tenantID, UserID: userID})
	if database.IsNoRows(err) {
		return apperr.NotFound("user")
	}
	return err
}

func (s *Service) UserRoles(ctx context.Context, tenantID, userID uuid.UUID) ([]RoleDTO, error) {
	if err := s.ensureMember(ctx, s.repo, tenantID, userID); err != nil {
		if _, ok := apperr.As(err); ok {
			return nil, err
		}
		return nil, apperr.Internal(err)
	}
	rs, err := s.repo.ListUserRoles(ctx, dbgen.ListUserRolesParams{TenantID: tenantID, UserID: userID})
	if err != nil {
		return nil, apperr.Internal(err)
	}
	return toSummaries(rs), nil
}

// SetUserRoles replaces a member's roles. The caller must hold all permissions
// of every role being added or removed; the last active owner cannot lose
// the Owner role.
func (s *Service) SetUserRoles(ctx context.Context, p authz.Principal, userID uuid.UUID, roleIDs []uuid.UUID) ([]RoleDTO, error) {
	roleIDs = uniqueIDs(roleIDs)
	var out []RoleDTO
	err := s.tx.WithTx(ctx, func(r Repository) error {
		if err := s.ensureMember(ctx, r, p.TenantID, userID); err != nil {
			return err
		}
		if err := s.ensureRolesInTenant(ctx, r, p.TenantID, roleIDs); err != nil {
			return err
		}
		current, err := r.ListUserRoles(ctx, dbgen.ListUserRolesParams{TenantID: p.TenantID, UserID: userID})
		if err != nil {
			return err
		}
		currentIDs := make([]uuid.UUID, len(current))
		for i, c := range current {
			currentIDs[i] = c.ID
		}
		added, removed := diffIDs(currentIDs, roleIDs)
		if len(added) == 0 && len(removed) == 0 {
			out = toSummaries(current)
			return nil
		}
		if err := s.ensureCanAssign(ctx, r, p, append(append([]uuid.UUID{}, added...), removed...)); err != nil {
			return err
		}
		for _, rid := range removed {
			for _, c := range current {
				if c.ID == rid && c.IsOwner {
					if err := s.ensureNotLastOwner(ctx, r, p.TenantID, userID); err != nil {
						return err
					}
				}
			}
			if _, err := r.RemoveUserRole(ctx, dbgen.RemoveUserRoleParams{TenantID: p.TenantID, UserID: userID, RoleID: rid}); err != nil {
				return err
			}
		}
		if len(added) > 0 {
			if err := r.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: p.TenantID, UserID: userID, RoleIds: added, AssignedBy: actorPtr(p)}); err != nil {
				return err
			}
		}
		if err := s.audit.Record(ctx, r, audit.Entry{TenantID: &p.TenantID, Action: audit.ActionRoleAssignmentChanged,
			TargetType: "user", TargetID: userID.String(),
			Metadata: map[string]any{"added_role_ids": added, "removed_role_ids": removed}}); err != nil {
			return err
		}
		rs, err := r.ListUserRoles(ctx, dbgen.ListUserRolesParams{TenantID: p.TenantID, UserID: userID})
		if err != nil {
			return err
		}
		out = toSummaries(rs)
		return nil
	})
	if err != nil {
		return nil, mapRoleErr(err)
	}
	s.authz.Invalidate(ctx, p.TenantID)
	return out, nil
}

// AssignRole adds one role to a member (idempotent).
func (s *Service) AssignRole(ctx context.Context, p authz.Principal, userID, roleID uuid.UUID) ([]RoleDTO, error) {
	current, err := s.UserRoles(ctx, p.TenantID, userID)
	if err != nil {
		return nil, err
	}
	ids := []uuid.UUID{roleID}
	for _, c := range current {
		ids = append(ids, c.ID)
	}
	return s.SetUserRoles(ctx, p, userID, ids)
}

// UnassignRole removes one role from a member.
func (s *Service) UnassignRole(ctx context.Context, p authz.Principal, userID, roleID uuid.UUID) ([]RoleDTO, error) {
	current, err := s.UserRoles(ctx, p.TenantID, userID)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	found := false
	for _, c := range current {
		if c.ID == roleID {
			found = true
			continue
		}
		ids = append(ids, c.ID)
	}
	if !found {
		return nil, apperr.NotFound("role assignment")
	}
	return s.SetUserRoles(ctx, p, userID, ids)
}

func (s *Service) ensureRolesInTenant(ctx context.Context, r Repository, tenantID uuid.UUID, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	n, err := r.CountRolesInTenant(ctx, dbgen.CountRolesInTenantParams{TenantID: tenantID, Ids: ids})
	if err != nil {
		return err
	}
	if int(n) != len(ids) {
		return apperr.Invalid("one or more roles do not exist in this organization")
	}
	return nil
}

// EnsureCanAssignRoles is used by other modules (users, invitations) that hand out roles.
func (s *Service) EnsureCanAssignRoles(ctx context.Context, p authz.Principal, roleIDs []uuid.UUID) error {
	roleIDs = uniqueIDs(roleIDs)
	if err := s.ensureRolesInTenant(ctx, s.repo, p.TenantID, roleIDs); err != nil {
		if _, ok := apperr.As(err); ok {
			return err
		}
		return apperr.Internal(err)
	}
	return s.ensureCanAssign(ctx, s.repo, p, roleIDs)
}

func (s *Service) ensureCanAssign(ctx context.Context, r Repository, p authz.Principal, roleIDs []uuid.UUID) error {
	if len(roleIDs) == 0 {
		return nil
	}
	codes, err := r.ListPermissionCodesForRoles(ctx, dbgen.ListPermissionCodesForRolesParams{TenantID: p.TenantID, RoleIds: roleIDs})
	if err != nil {
		return err
	}
	return authz.EnsureCanGrant(p, codes)
}

func (s *Service) ensureNotLastOwner(ctx context.Context, r Repository, tenantID, userID uuid.UUID) error {
	n, err := r.CountActiveOwners(ctx, dbgen.CountActiveOwnersParams{TenantID: tenantID, ExcludedUserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return apperr.Conflict(apperr.CodeLastOwner, "the organization must keep at least one active owner")
	}
	return nil
}

func mapRoleErr(err error) error {
	if _, ok := apperr.As(err); ok {
		return err
	}
	if database.IsUniqueViolation(err, "roles_tenant_name_key") {
		return apperr.Conflict("ROLE_NAME_TAKEN", "a role with this name already exists")
	}
	return apperr.Internal(err)
}

func actorPtr(p authz.Principal) *uuid.UUID {
	if p.Type != authz.ActorUser {
		return nil
	}
	id := p.UserID
	return &id
}

func uniqueIDs(ids []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func diffIDs(old, new []uuid.UUID) (added, removed []uuid.UUID) {
	o, n := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, id := range old {
		o[id] = true
	}
	for _, id := range new {
		n[id] = true
		if !o[id] {
			added = append(added, id)
		}
	}
	for _, id := range old {
		if !n[id] {
			removed = append(removed, id)
		}
	}
	return
}
