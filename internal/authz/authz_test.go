package authz

import (
	"reflect"
	"testing"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
)

func TestPermissionSet(t *testing.T) {
	s := NewPermissionSet("user:read", "user:create", "user:read")
	if !s.Has("user:read") || s.Has("user:delete") || len(s) != 2 {
		t.Fatalf("unexpected set %v", s)
	}
	if got := s.Missing([]string{"user:read", "user:delete", "audit:read"}); !reflect.DeepEqual(got, []string{"user:delete", "audit:read"}) {
		t.Fatalf("Missing = %v", got)
	}
	if got := s.Codes(); !reflect.DeepEqual(got, []string{"user:create", "user:read"}) {
		t.Fatalf("Codes not sorted: %v", got)
	}
}

func TestDiff(t *testing.T) {
	added, removed := Diff([]string{"a", "b", "c"}, []string{"b", "c", "d", "d"})
	if !reflect.DeepEqual(added, []string{"d"}) || !reflect.DeepEqual(removed, []string{"a"}) {
		t.Fatalf("added=%v removed=%v", added, removed)
	}
}

func TestEnsureCanGrant(t *testing.T) {
	p := Principal{Permissions: NewPermissionSet("user:read", "role:update")}
	if err := EnsureCanGrant(p, []string{"user:read"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	err := EnsureCanGrant(p, []string{"user:read", "audit:read"})
	ae, ok := apperr.As(err)
	if !ok || ae.Code != apperr.CodePrivilegeEscalation || ae.Kind != apperr.KindForbidden {
		t.Fatalf("expected PRIVILEGE_ESCALATION, got %v", err)
	}
}
