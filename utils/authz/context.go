package authz

import "github.com/gin-gonic/gin"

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
