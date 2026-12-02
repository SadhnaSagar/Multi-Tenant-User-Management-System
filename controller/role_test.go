package controller

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
)

// fakeRoleRepo embeds the interface so only the methods a test needs are
// implemented; calling anything else panics, which flags unexpected queries.
type fakeRoleRepo struct {
	RoleStore
	role        model.Role
	rolePerms   []string
	userRoles   []model.Role
	allCodes    []string
	owners      int32
	removed     []uuid.UUID
	permsSet    []string
	auditWrites int
}

func (f *fakeRoleRepo) CountPermissionsByCodes(_ context.Context, codes []string) (int32, error) {
	return int32(len(codes)), nil
}
func (f *fakeRoleRepo) GetRoleForUpdate(context.Context, model.GetRoleForUpdateParams) (model.Role, error) {
	return f.role, nil
}
func (f *fakeRoleRepo) ListRolePermissionCodes(context.Context, uuid.UUID) ([]string, error) {
	return f.rolePerms, nil
}
func (f *fakeRoleRepo) DeleteRolePermissions(context.Context, uuid.UUID) error { return nil }
func (f *fakeRoleRepo) AddRolePermissions(_ context.Context, a model.AddRolePermissionsParams) error {
	f.permsSet = a.Codes
	return nil
}
func (f *fakeRoleRepo) BumpRoleVersion(context.Context, model.BumpRoleVersionParams) error {
	return nil
}
func (f *fakeRoleRepo) CountRoleUsers(context.Context, model.CountRoleUsersParams) (int32, error) {
	return 0, nil
}
func (f *fakeRoleRepo) InsertAuditLog(context.Context, model.InsertAuditLogParams) error {
	f.auditWrites++
	return nil
}
func (f *fakeRoleRepo) GetMembership(context.Context, model.GetMembershipParams) (model.TenantMembership, error) {
	return model.TenantMembership{}, nil
}
func (f *fakeRoleRepo) CountRolesInTenant(_ context.Context, a model.CountRolesInTenantParams) (int32, error) {
	return int32(len(a.Ids)), nil
}
func (f *fakeRoleRepo) ListUserRoles(context.Context, model.ListUserRolesParams) ([]model.Role, error) {
	return f.userRoles, nil
}
func (f *fakeRoleRepo) ListPermissionCodesForRoles(context.Context, model.ListPermissionCodesForRolesParams) ([]string, error) {
	return f.allCodes, nil
}
func (f *fakeRoleRepo) CountActiveOwners(context.Context, model.CountActiveOwnersParams) (int32, error) {
	return f.owners, nil
}
func (f *fakeRoleRepo) RemoveUserRole(_ context.Context, a model.RemoveUserRoleParams) (int64, error) {
	f.removed = append(f.removed, a.RoleID)
	return 1, nil
}

type fakeRoleTx struct{ r *fakeRoleRepo }

func (t fakeRoleTx) WithTx(_ context.Context, fn func(RoleStore) error) error { return fn(t.r) }

type countingInvalidator struct{ n int }

func (c *countingInvalidator) Invalidate(context.Context, uuid.UUID) { c.n++ }

func newRoleSvc(r *fakeRoleRepo) (*RoleService, *countingInvalidator) {
	inv := &countingInvalidator{}
	return NewRoleService(r, fakeRoleTx{r}, inv, NewRecorder()), inv
}

func rolePrincipal(perms ...string) authz.Principal {
	return authz.Principal{Type: authz.ActorUser, UserID: uuid.New(), TenantID: uuid.New(), Scope: authz.ScopeTenant,
		Permissions: authz.NewPermissionSet(perms...)}
}

func codeOf(err error) string {
	if ae, ok := apperr.As(err); ok {
		return ae.Code
	}
	return ""
}

func TestSetPermissions_BlocksEscalation(t *testing.T) {
	r := &fakeRoleRepo{role: model.Role{ID: uuid.New(), Version: 1}, rolePerms: []string{"user:read"}}
	svc, inv := newRoleSvc(r)
	p := rolePrincipal("role:update", "user:read") // does not hold user:delete
	_, err := svc.SetPermissions(context.Background(), p, r.role.ID, []string{"user:read", "user:delete"}, "")
	if codeOf(err) != apperr.CodePrivilegeEscalation {
		t.Fatalf("expected PRIVILEGE_ESCALATION, got %v", err)
	}
	if r.permsSet != nil || inv.n != 0 {
		t.Fatal("nothing must be written or invalidated on rejection")
	}
}

func TestSetPermissions_AppliesDiffAuditsAndInvalidates(t *testing.T) {
	r := &fakeRoleRepo{role: model.Role{ID: uuid.New(), Version: 1}, rolePerms: []string{"user:read"}}
	svc, inv := newRoleSvc(r)
	p := rolePrincipal("role:update", "user:read", "user:create")
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, []string{"user:create"}, ""); err != nil {
		t.Fatal(err)
	}
	if len(r.permsSet) != 1 || r.permsSet[0] != "user:create" || r.auditWrites != 1 || inv.n != 1 {
		t.Fatalf("perms=%v audit=%d invalidations=%d", r.permsSet, r.auditWrites, inv.n)
	}
}

func TestSetPermissions_OwnerRoleProtectedAndVersionCheck(t *testing.T) {
	r := &fakeRoleRepo{role: model.Role{ID: uuid.New(), IsOwner: true, Version: 1}}
	svc, _ := newRoleSvc(r)
	p := rolePrincipal("role:update")
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, nil, ""); codeOf(err) != apperr.CodeOwnerRoleProtected {
		t.Fatalf("expected OWNER_ROLE_PROTECTED, got %v", err)
	}
	r.role.IsOwner = false
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, nil, "v99"); codeOf(err) != apperr.CodeVersionMismatch {
		t.Fatalf("expected VERSION_MISMATCH, got %v", err)
	}
}

func TestSetUserRoles_KeepsLastOwner(t *testing.T) {
	ownerRole := model.Role{ID: uuid.New(), IsOwner: true}
	r := &fakeRoleRepo{userRoles: []model.Role{ownerRole}, allCodes: []string{"user:read"}, owners: 0}
	svc, _ := newRoleSvc(r)
	p := rolePrincipal("role:assign", "user:read")
	_, err := svc.SetUserRoles(context.Background(), p, uuid.New(), nil)
	if codeOf(err) != apperr.CodeLastOwner {
		t.Fatalf("expected LAST_OWNER, got %v", err)
	}
	if len(r.removed) != 0 {
		t.Fatal("owner role must not be removed")
	}
	r.owners = 1 // another owner exists
	if _, err := svc.SetUserRoles(context.Background(), p, uuid.New(), nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.removed) != 1 {
		t.Fatal("owner role should have been removed")
	}
}

func TestDiffIDs(t *testing.T) {
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	added, removed := diffIDs([]uuid.UUID{a, b}, []uuid.UUID{b, c})
	if len(added) != 1 || added[0] != c || len(removed) != 1 || removed[0] != a {
		t.Fatalf("added=%v removed=%v", added, removed)
	}
	if got := uniqueIDs([]uuid.UUID{a, a, b}); len(got) != 2 {
		t.Fatalf("uniqueIDs = %v", got)
	}
}
