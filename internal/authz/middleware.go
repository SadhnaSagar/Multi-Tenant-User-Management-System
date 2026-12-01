package authz

import (
	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
)

// GinPrincipalKey is where the authentication middleware stores the principal.
const GinPrincipalKey = "principal"

// MustPrincipal returns the authenticated principal. Handlers behind the
// authentication middleware can rely on it being present.
func MustPrincipal(c *gin.Context) Principal {
	if v, ok := c.Get(GinPrincipalKey); ok {
		if p, ok := v.(Principal); ok {
			return p
		}
	}
	panic("authz: principal missing; route is not behind the authentication middleware")
}

// Require allows the request only if the caller holds every listed
// permission. Authentication failures were already turned into 401 by the
// authentication middleware; a valid caller lacking permissions gets 403.
func Require(m *metrics.Metrics, codes ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := MustPrincipal(c)
		if p.Scope != ScopeTenant {
			m.AuthzDecisions.WithLabelValues("denied").Inc()
			httpx.Fail(c, apperr.Forbidden("this endpoint requires an organization-scoped token"))
			return
		}
		if missing := p.Permissions.Missing(codes); len(missing) > 0 {
			m.AuthzDecisions.WithLabelValues("denied").Inc()
			httpx.Fail(c, apperr.Forbidden("you do not have permission to perform this action").
				WithDetails(map[string]any{"missing_permissions": missing}))
			return
		}
		m.AuthzDecisions.WithLabelValues("allowed").Inc()
		c.Next()
	}
}

// RequireTenant allows any tenant-scoped caller (user or API key).
func RequireTenant() gin.HandlerFunc {
	return func(c *gin.Context) {
		if MustPrincipal(c).Scope != ScopeTenant {
			httpx.Fail(c, apperr.Forbidden("this endpoint requires an organization-scoped token"))
			return
		}
		c.Next()
	}
}

// RequireUser rejects API keys (e.g. for /me endpoints or managing API keys,
// so a leaked key cannot mint new keys).
func RequireUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !MustPrincipal(c).IsUser() {
			httpx.Fail(c, apperr.Forbidden("this endpoint is only available to users, not API keys"))
			return
		}
		c.Next()
	}
}

// RequirePlatformAdmin allows only platform-scoped super-admin tokens.
func RequirePlatformAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := MustPrincipal(c)
		if p.Scope != ScopePlatform || !p.IsPlatformAdmin {
			httpx.Fail(c, apperr.Forbidden("platform administrator access required"))
			return
		}
		c.Next()
	}
}
