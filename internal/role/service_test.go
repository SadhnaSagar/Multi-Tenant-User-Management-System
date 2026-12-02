package role

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// fakeRepo embeds the interface so only the methods a test needs are
// implemented; calling anything else panics, which flags unexpected queries.
type fakeRepo struct {
	Repository
	role        dbgen.Role
	rolePerms   []string
	userRoles   []dbgen.Role
	allCodes    []string
	owners      int32
	removed     []uuid.UUID
	permsSet    []string
	auditWrites int
}

func (f *fakeRepo) CountPermissionsByCodes(_ context.Context, codes []string) (int32, error) {
	return int32(len(codes)), nil
}
func (f *fakeRepo) GetRoleForUpdate(context.Context, dbgen.GetRoleForUpdateParams) (dbgen.Role, error) {
	return f.role, nil
}
func (f *fakeRepo) ListRolePermissionCodes(context.Context, uuid.UUID) ([]string, error) {
	return f.rolePerms, nil
}
func (f *fakeRepo) DeleteRolePermissions(context.Context, uuid.UUID) error { return nil }
func (f *fakeRepo) AddRolePermissions(_ context.Context, a dbgen.AddRolePermissionsParams) error {
	f.permsSet = a.Codes
	return nil
}
func (f *fakeRepo) BumpRoleVersion(context.Context, dbgen.BumpRoleVersionParams) error { return nil }
func (f *fakeRepo) CountRoleUsers(context.Context, dbgen.CountRoleUsersParams) (int32, error) {
	return 0, nil
}
func (f *fakeRepo) InsertAuditLog(context.Context, dbgen.InsertAuditLogParams) error {
	f.auditWrites++
	return nil
}
func (f *fakeRepo) GetMembership(context.Context, dbgen.GetMembershipParams) (dbgen.TenantMembership, error) {
	return dbgen.TenantMembership{}, nil
}
func (f *fakeRepo) CountRolesInTenant(_ context.Context, a dbgen.CountRolesInTenantParams) (int32, error) {
	return int32(len(a.Ids)), nil
}
func (f *fakeRepo) ListUserRoles(context.Context, dbgen.ListUserRolesParams) ([]dbgen.Role, error) {
	return f.userRoles, nil
}
func (f *fakeRepo) ListPermissionCodesForRoles(context.Context, dbgen.ListPermissionCodesForRolesParams) ([]string, error) {
	return f.allCodes, nil
}
func (f *fakeRepo) CountActiveOwners(context.Context, dbgen.CountActiveOwnersParams) (int32, error) {
	return f.owners, nil
}
func (f *fakeRepo) RemoveUserRole(_ context.Context, a dbgen.RemoveUserRoleParams) (int64, error) {
	f.removed = append(f.removed, a.RoleID)
	return 1, nil
}

type fakeTx struct{ r *fakeRepo }

func (t fakeTx) WithTx(_ context.Context, fn func(Repository) error) error { return fn(t.r) }

type countingInvalidator struct{ n int }

func (c *countingInvalidator) Invalidate(context.Context, uuid.UUID) { c.n++ }

func newSvc(r *fakeRepo) (*Service, *countingInvalidator) {
	inv := &countingInvalidator{}
	return NewService(r, fakeTx{r}, inv, audit.NewRecorder()), inv
}

func principal(perms ...string) authz.Principal {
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
	r := &fakeRepo{role: dbgen.Role{ID: uuid.New(), Version: 1}, rolePerms: []string{"user:read"}}
	svc, inv := newSvc(r)
	p := principal("role:update", "user:read") // does not hold user:delete
	_, err := svc.SetPermissions(context.Background(), p, r.role.ID, []string{"user:read", "user:delete"}, "")
	if codeOf(err) != apperr.CodePrivilegeEscalation {
		t.Fatalf("expected PRIVILEGE_ESCALATION, got %v", err)
	}
	if r.permsSet != nil || inv.n != 0 {
		t.Fatal("nothing must be written or invalidated on rejection")
	}
}

func TestSetPermissions_AppliesDiffAuditsAndInvalidates(t *testing.T) {
	r := &fakeRepo{role: dbgen.Role{ID: uuid.New(), Version: 1}, rolePerms: []string{"user:read"}}
	svc, inv := newSvc(r)
	p := principal("role:update", "user:read", "user:create")
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, []string{"user:create"}, ""); err != nil {
		t.Fatal(err)
	}
	if len(r.permsSet) != 1 || r.permsSet[0] != "user:create" || r.auditWrites != 1 || inv.n != 1 {
		t.Fatalf("perms=%v audit=%d invalidations=%d", r.permsSet, r.auditWrites, inv.n)
	}
}

func TestSetPermissions_OwnerRoleProtectedAndVersionCheck(t *testing.T) {
	r := &fakeRepo{role: dbgen.Role{ID: uuid.New(), IsOwner: true, Version: 1}}
	svc, _ := newSvc(r)
	p := principal("role:update")
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, nil, ""); codeOf(err) != apperr.CodeOwnerRoleProtected {
		t.Fatalf("expected OWNER_ROLE_PROTECTED, got %v", err)
	}
	r.role.IsOwner = false
	if _, err := svc.SetPermissions(context.Background(), p, r.role.ID, nil, "v99"); codeOf(err) != apperr.CodeVersionMismatch {
		t.Fatalf("expected VERSION_MISMATCH, got %v", err)
	}
}

func TestSetUserRoles_KeepsLastOwner(t *testing.T) {
	ownerRole := dbgen.Role{ID: uuid.New(), IsOwner: true}
	r := &fakeRepo{userRoles: []dbgen.Role{ownerRole}, allCodes: []string{"user:read"}, owners: 0}
	svc, _ := newSvc(r)
	p := principal("role:assign", "user:read")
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
