// Package authz implements authorization: who the caller is (Principal), what
// they may do (PermissionSet), a Redis-cached permission resolver, and the
// gin middleware that enforces permissions (401 vs 403).
package authz

import (
	"context"
	"slices"
	"sort"

	"github.com/google/uuid"
)

// Permission codes (resource:action). Must match migration 000002.
const (
	TenantRead       = "tenant:read"
	TenantUpdate     = "tenant:update"
	UserCreate       = "user:create"
	UserRead         = "user:read"
	UserUpdate       = "user:update"
	UserDelete       = "user:delete"
	RoleCreate       = "role:create"
	RoleRead         = "role:read"
	RoleUpdate       = "role:update"
	RoleDelete       = "role:delete"
	RoleAssign       = "role:assign"
	PermissionRead   = "permission:read"
	InvitationCreate = "invitation:create"
	InvitationRead   = "invitation:read"
	InvitationDelete = "invitation:delete"
	SessionRead      = "session:read"
	SessionDelete    = "session:delete"
	APIKeyCreate     = "apikey:create"
	APIKeyRead       = "apikey:read"
	APIKeyDelete     = "apikey:delete"
	AuditRead        = "audit:read"
)

type ActorType string

const (
	ActorUser   ActorType = "user"
	ActorAPIKey ActorType = "api_key"
)

type Scope string

const (
	ScopeTenant   Scope = "tenant"   // token bound to exactly one tenant
	ScopePlatform Scope = "platform" // platform super-admin token (no tenant)
)

// Principal is the authenticated caller. TenantID always comes from the
// verified token/API key, never from the request, which is the foundation
// of tenant isolation.
type Principal struct {
	Type            ActorType
	UserID          uuid.UUID // zero for API keys
	APIKeyID        uuid.UUID // zero for users
	Email           string
	TenantID        uuid.UUID // zero for platform scope
	SessionID       uuid.UUID
	Scope           Scope
	IsPlatformAdmin bool
	MFASetupPending bool // tenant requires MFA and the user has not enrolled yet
	Permissions     PermissionSet
}

func (p Principal) Has(code string) bool { return p.Permissions.Has(code) }

// ActorID returns the id recorded as "actor" in audit logs.
func (p Principal) ActorID() uuid.UUID {
	if p.Type == ActorAPIKey {
		return p.APIKeyID
	}
	return p.UserID
}

func (p Principal) IsUser() bool { return p.Type == ActorUser }

// PermissionSet is an immutable set of permission codes.
type PermissionSet map[string]struct{}

func NewPermissionSet(codes ...string) PermissionSet {
	s := make(PermissionSet, len(codes))
	for _, c := range codes {
		s[c] = struct{}{}
	}
	return s
}

func (s PermissionSet) Has(code string) bool { _, ok := s[code]; return ok }

// Missing returns the codes from want that are not in the set.
func (s PermissionSet) Missing(want []string) []string {
	var out []string
	for _, c := range want {
		if !s.Has(c) {
			out = append(out, c)
		}
	}
	return out
}

func (s PermissionSet) Codes() []string {
	out := make([]string, 0, len(s))
	for c := range s {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Diff returns codes added and removed going from old to new.
func Diff(old, new []string) (added, removed []string) {
	added, removed = []string{}, []string{}
	o, n := NewPermissionSet(old...), NewPermissionSet(new...)
	for _, c := range new {
		if !o.Has(c) && !slices.Contains(added, c) {
			added = append(added, c)
		}
	}
	for _, c := range old {
		if !n.Has(c) && !slices.Contains(removed, c) {
			removed = append(removed, c)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// Dedupe returns the unique, sorted codes.
func Dedupe(codes []string) []string { return NewPermissionSet(codes...).Codes() }

type principalKey struct{}

// WithPrincipal stores the principal in a context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the principal stored in ctx.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
