package middleware

import (
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/logger"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/utils/token"
)

// APIKeyPrefix marks API keys so they are recognisable in logs and secret scanners.
const APIKeyPrefix = "umk_"

// mfaSetupAllowed lists the routes a user may call while the tenant forces
// MFA enrolment and the user has not enrolled yet.
var mfaSetupAllowed = []string{"/api/v1/me/mfa/", "/api/v1/auth/logout", "/api/v1/me"}

// Authenticate resolves the caller from a Bearer JWT or an API key and stores
// the Principal. Every failure here is a 401: the caller is not (or no
// longer) authenticated. Permission checks (403) happen later in authz.Require.
func Authenticate(tm *token.TokenManager, resolver *authz.Resolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		header := c.GetHeader("Authorization")
		apiKey := c.GetHeader("X-API-Key")
		if strings.HasPrefix(header, "ApiKey ") {
			apiKey = strings.TrimSpace(strings.TrimPrefix(header, "ApiKey "))
		}

		var p authz.Principal
		switch {
		case apiKey != "":
			if !strings.HasPrefix(apiKey, APIKeyPrefix) {
				unauthorized(c, apperr.CodeUnauthorized, "invalid API key")
				return
			}
			var err error
			p, err = resolver.ResolveAPIKey(ctx, security.HashToken(apiKey))
			switch {
			case errors.Is(err, authz.ErrTenantSuspended):
				unauthorized(c, apperr.CodeTenantSuspended, "the organization is suspended")
				return
			case errors.Is(err, authz.ErrInvalidAPIKey):
				unauthorized(c, apperr.CodeUnauthorized, "invalid, expired or revoked API key")
				return
			case err != nil:
				httpx.Fail(c, apperr.Internal(err))
				return
			}

		case strings.HasPrefix(header, "Bearer "):
			claims, err := tm.Parse(strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")), token.TokenTypeAccess)
			if errors.Is(err, token.ErrTokenExpired) {
				unauthorized(c, apperr.CodeTokenExpired, "access token expired; use the refresh token")
				return
			}
			if err != nil {
				unauthorized(c, apperr.CodeUnauthorized, "invalid access token")
				return
			}
			userID, tenantID, sessionID, err := claims.IDs()
			if err != nil {
				unauthorized(c, apperr.CodeUnauthorized, "invalid access token")
				return
			}
			p = authz.Principal{
				Type: authz.ActorUser, UserID: userID, Email: claims.Email, TenantID: tenantID,
				SessionID: sessionID, Scope: authz.Scope(claims.Scope), IsPlatformAdmin: claims.Platform,
				MFASetupPending: claims.MFASetup, Permissions: authz.PermissionSet{},
			}
			switch {
			case p.Scope == authz.ScopeTenant:
				perms, err := resolver.AuthorizeSession(ctx, tenantID, userID, sessionID)
				switch {
				case errors.Is(err, authz.ErrSessionRevoked):
					unauthorized(c, apperr.CodeSessionRevoked, "session has been signed out")
					return
				case errors.Is(err, authz.ErrTenantSuspended):
					unauthorized(c, apperr.CodeTenantSuspended, "the organization is suspended")
					return
				case errors.Is(err, authz.ErrNoAccess):
					unauthorized(c, apperr.CodeUnauthorized, "your access to this organization has been removed or disabled")
					return
				case err != nil:
					httpx.Fail(c, apperr.Internal(err))
					return
				}
				p.Permissions = perms
			case p.Scope == authz.ScopePlatform && p.IsPlatformAdmin:
				if err := resolver.CheckSession(ctx, sessionID); err != nil {
					if errors.Is(err, authz.ErrSessionRevoked) {
						unauthorized(c, apperr.CodeSessionRevoked, "session has been signed out")
						return
					}
					httpx.Fail(c, apperr.Internal(err))
					return
				}
			default:
				unauthorized(c, apperr.CodeUnauthorized, "invalid access token")
				return
			}
			if p.MFASetupPending && !mfaSetupRoute(c.FullPath()) {
				httpx.Fail(c, apperr.ForbiddenCode(apperr.CodeMFASetupRequired,
					"your organization requires two-factor authentication; enrol via /api/v1/me/mfa/setup first"))
				return
			}

		default:
			c.Header("WWW-Authenticate", `Bearer realm="api"`)
			unauthorized(c, apperr.CodeUnauthorized, "authentication required")
			return
		}

		c.Set(authz.GinPrincipalKey, p)
		ctx = authz.WithPrincipal(ctx, p)
		l := logger.FromContext(ctx).With("actor_type", string(p.Type), "actor_id", p.ActorID().String())
		if p.TenantID != uuid.Nil {
			l = l.With("tenant_id", p.TenantID.String())
		}
		c.Request = c.Request.WithContext(logger.WithContext(ctx, l))
		c.Next()
	}
}

func mfaSetupRoute(path string) bool {
	for _, allowed := range mfaSetupAllowed {
		if path == allowed || (strings.HasSuffix(allowed, "/") && strings.HasPrefix(path, allowed)) {
			return true
		}
	}
	return false
}

func unauthorized(c *gin.Context, code, msg string) {
	httpx.Fail(c, apperr.Unauthenticated(code, msg))
}
