package middleware

import (
	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/metrics"
)

// Require allows the request only if the caller holds every listed
// permission. Authentication failures were already turned into 401 by the
// authentication middleware; a valid caller lacking permissions gets 403.
func Require(m *metrics.Metrics, codes ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := authz.MustPrincipal(c)
		if p.Scope != authz.ScopeTenant {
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
		if authz.MustPrincipal(c).Scope != authz.ScopeTenant {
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
		if !authz.MustPrincipal(c).IsUser() {
			httpx.Fail(c, apperr.Forbidden("this endpoint is only available to users, not API keys"))
			return
		}
		c.Next()
	}
}

// RequirePlatformAdmin allows only platform-scoped super-admin tokens.
func RequirePlatformAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := authz.MustPrincipal(c)
		if p.Scope != authz.ScopePlatform || !p.IsPlatformAdmin {
			httpx.Fail(c, apperr.Forbidden("platform administrator access required"))
			return
		}
		c.Next()
	}
}
