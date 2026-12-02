package controller

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sadhnasagar/multi-tenant-user-management-system/model"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
)

type fakeUserRepo struct {
	UserStore
	isOwner  bool
	owners   int32
	deleted  bool
	existing bool
	member   bool
}

func (f *fakeUserRepo) GetMembership(context.Context, model.GetMembershipParams) (model.TenantMembership, error) {
	if f.member {
		return model.TenantMembership{}, nil
	}
	return model.TenantMembership{}, pgx.ErrNoRows
}

func (f *fakeUserRepo) GetMembershipForUpdate(context.Context, model.GetMembershipForUpdateParams) (model.TenantMembership, error) {
	return model.TenantMembership{Status: "active"}, nil
}
func (f *fakeUserRepo) IsOwner(context.Context, model.IsOwnerParams) (bool, error) {
	return f.isOwner, nil
}
func (f *fakeUserRepo) CountActiveOwners(context.Context, model.CountActiveOwnersParams) (int32, error) {
	return f.owners, nil
}
func (f *fakeUserRepo) DeleteUserRoles(context.Context, model.DeleteUserRolesParams) error {
	return nil
}
func (f *fakeUserRepo) SoftDeleteMembership(context.Context, model.SoftDeleteMembershipParams) (int64, error) {
	f.deleted = true
	return 1, nil
}
func (f *fakeUserRepo) RevokeTenantUserSessions(context.Context, model.RevokeTenantUserSessionsParams) ([]uuid.UUID, error) {
	return []uuid.UUID{uuid.New()}, nil
}
func (f *fakeUserRepo) InsertAuditLog(context.Context, model.InsertAuditLogParams) error { return nil }
func (f *fakeUserRepo) GetUserByEmail(context.Context, string) (model.User, error) {
	if f.existing {
		return model.User{ID: uuid.New()}, nil
	}
	return model.User{}, pgx.ErrNoRows
}

type fakeUserTx struct{ r *fakeUserRepo }

func (t fakeUserTx) WithTx(_ context.Context, fn func(UserStore) error) error { return fn(t.r) }

type allowRoles struct{}

func (allowRoles) EnsureCanAssignRoles(context.Context, authz.Principal, []uuid.UUID) error {
	return nil
}

type nopCache struct{ invalidated, revoked int }

func (c *nopCache) Invalidate(context.Context, uuid.UUID)                   { c.invalidated++ }
func (c *nopCache) MarkSessionsRevoked(_ context.Context, ids ...uuid.UUID) { c.revoked += len(ids) }

func newUserSvc(r *fakeUserRepo) (*UserService, *nopCache) {
	c := &nopCache{}
	return NewUserService(r, fakeUserTx{r}, security.NewHasher(10), allowRoles{}, c, NewRecorder()), c
}

func userPrincipal() authz.Principal {
	return authz.Principal{Type: authz.ActorUser, UserID: uuid.New(), TenantID: uuid.New(), Scope: authz.ScopeTenant}
}

func code(err error) string {
	if ae, ok := apperr.As(err); ok {
		return ae.Code
	}
	return ""
}

func TestDelete_CannotRemoveSelf(t *testing.T) {
	r := &fakeUserRepo{}
	svc, _ := newUserSvc(r)
	p := userPrincipal()
	if err := svc.Delete(context.Background(), p, p.UserID); code(err) != apperr.CodeConflict || r.deleted {
		t.Fatalf("expected CONFLICT without deleting, got %v", err)
	}
}

func TestDelete_LastOwnerProtected(t *testing.T) {
	r := &fakeUserRepo{isOwner: true, owners: 0}
	svc, _ := newUserSvc(r)
	if err := svc.Delete(context.Background(), userPrincipal(), uuid.New()); code(err) != apperr.CodeLastOwner || r.deleted {
		t.Fatalf("expected LAST_OWNER, got %v", err)
	}
}

func TestDelete_RevokesSessionsAndInvalidatesCache(t *testing.T) {
	r := &fakeUserRepo{}
	svc, c := newUserSvc(r)
	if err := svc.Delete(context.Background(), userPrincipal(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if !r.deleted || c.invalidated != 1 || c.revoked != 1 {
		t.Fatalf("deleted=%v invalidated=%d revoked=%d", r.deleted, c.invalidated, c.revoked)
	}
}

func TestCreate_EnforcesPasswordPolicy(t *testing.T) {
	r := &fakeUserRepo{}
	svc, _ := newUserSvc(r)
	_, err := svc.Create(context.Background(), userPrincipal(), CreateUserInput{Email: "a@b.test", FullName: "A", Password: "short"})
	if code(err) != apperr.CodeWeakPassword {
		t.Fatalf("expected WEAK_PASSWORD, got %v", err)
	}
}

func TestCreate_ExistingMemberIsConflict(t *testing.T) {
	r := &fakeUserRepo{existing: true, member: true}
	svc, _ := newUserSvc(r)
	_, err := svc.Create(context.Background(), userPrincipal(), CreateUserInput{Email: "a@b.test", FullName: "A"})
	if code(err) != "ALREADY_MEMBER" {
		t.Fatalf("expected ALREADY_MEMBER, got %v", err)
	}
}
