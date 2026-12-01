package user

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

type fakeRepo struct {
	Repository
	isOwner  bool
	owners   int32
	tenant   dbgen.Tenant
	deleted  bool
	existing bool
}

func (f *fakeRepo) GetMembershipForUpdate(context.Context, dbgen.GetMembershipForUpdateParams) (dbgen.TenantMembership, error) {
	return dbgen.TenantMembership{Status: "active"}, nil
}
func (f *fakeRepo) IsOwner(context.Context, dbgen.IsOwnerParams) (bool, error) { return f.isOwner, nil }
func (f *fakeRepo) CountActiveOwners(context.Context, dbgen.CountActiveOwnersParams) (int32, error) {
	return f.owners, nil
}
func (f *fakeRepo) DeleteUserRoles(context.Context, dbgen.DeleteUserRolesParams) error { return nil }
func (f *fakeRepo) SoftDeleteMembership(context.Context, dbgen.SoftDeleteMembershipParams) (int64, error) {
	f.deleted = true
	return 1, nil
}
func (f *fakeRepo) RevokeTenantUserSessions(context.Context, dbgen.RevokeTenantUserSessionsParams) ([]uuid.UUID, error) {
	return []uuid.UUID{uuid.New()}, nil
}
func (f *fakeRepo) InsertAuditLog(context.Context, dbgen.InsertAuditLogParams) error { return nil }
func (f *fakeRepo) GetTenantByID(context.Context, uuid.UUID) (dbgen.Tenant, error) {
	return f.tenant, nil
}
func (f *fakeRepo) GetUserByEmail(context.Context, string) (dbgen.User, error) {
	if f.existing {
		return dbgen.User{ID: uuid.New()}, nil
	}
	return dbgen.User{}, pgx.ErrNoRows
}

type fakeTx struct{ r *fakeRepo }

func (t fakeTx) WithTx(_ context.Context, fn func(Repository) error) error { return fn(t.r) }

type allowRoles struct{}

func (allowRoles) EnsureCanAssignRoles(context.Context, authz.Principal, []uuid.UUID) error {
	return nil
}

type nopCache struct{ invalidated, revoked int }

func (c *nopCache) Invalidate(context.Context, uuid.UUID)                   { c.invalidated++ }
func (c *nopCache) MarkSessionsRevoked(_ context.Context, ids ...uuid.UUID) { c.revoked += len(ids) }

func newSvc(r *fakeRepo) (*Service, *nopCache) {
	c := &nopCache{}
	return NewService(r, fakeTx{r}, security.NewHasher(10), allowRoles{}, c, audit.NewRecorder()), c
}

func principal() authz.Principal {
	return authz.Principal{Type: authz.ActorUser, UserID: uuid.New(), TenantID: uuid.New(), Scope: authz.ScopeTenant}
}

func code(err error) string {
	if ae, ok := apperr.As(err); ok {
		return ae.Code
	}
	return ""
}

func TestDelete_CannotRemoveSelf(t *testing.T) {
	r := &fakeRepo{}
	svc, _ := newSvc(r)
	p := principal()
	if err := svc.Delete(context.Background(), p, p.UserID); code(err) != apperr.CodeConflict || r.deleted {
		t.Fatalf("expected CONFLICT without deleting, got %v", err)
	}
}

func TestDelete_LastOwnerProtected(t *testing.T) {
	r := &fakeRepo{isOwner: true, owners: 0}
	svc, _ := newSvc(r)
	if err := svc.Delete(context.Background(), principal(), uuid.New()); code(err) != apperr.CodeLastOwner || r.deleted {
		t.Fatalf("expected LAST_OWNER, got %v", err)
	}
}

func TestDelete_RevokesSessionsAndInvalidatesCache(t *testing.T) {
	r := &fakeRepo{}
	svc, c := newSvc(r)
	if err := svc.Delete(context.Background(), principal(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if !r.deleted || c.invalidated != 1 || c.revoked != 1 {
		t.Fatalf("deleted=%v invalidated=%d revoked=%d", r.deleted, c.invalidated, c.revoked)
	}
}

func TestCreate_EnforcesTenantPasswordPolicy(t *testing.T) {
	r := &fakeRepo{tenant: dbgen.Tenant{PasswordMinLength: 14, PasswordRequireSymbol: true}}
	svc, _ := newSvc(r)
	_, err := svc.Create(context.Background(), principal(), CreateInput{Email: "a@b.test", FullName: "A", Password: "Passw0rd1234"})
	if code(err) != apperr.CodeWeakPassword {
		t.Fatalf("expected WEAK_PASSWORD, got %v", err)
	}
}

func TestCreate_ExistingAccountMustBeInvited(t *testing.T) {
	r := &fakeRepo{tenant: dbgen.Tenant{PasswordMinLength: 8}, existing: true}
	svc, _ := newSvc(r)
	_, err := svc.Create(context.Background(), principal(), CreateInput{Email: "a@b.test", FullName: "A", Password: "Passw0rd!x"})
	if code(err) != "EMAIL_TAKEN" {
		t.Fatalf("expected EMAIL_TAKEN, got %v", err)
	}
}
