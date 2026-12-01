package authz

import "github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"

// EnsureCanGrant prevents privilege escalation: a caller may only grant,
// revoke or hand out (via roles, invitations or API keys) permissions that
// they hold themselves. Without this rule anyone with role:update could add
// every permission to their own role.
func EnsureCanGrant(p Principal, codes []string) error {
	if missing := p.Permissions.Missing(codes); len(missing) > 0 {
		return apperr.ForbiddenCode(apperr.CodePrivilegeEscalation,
			"you cannot grant or revoke permissions you do not hold yourself").
			WithDetails(map[string]any{"missing_permissions": missing})
	}
	return nil
}
