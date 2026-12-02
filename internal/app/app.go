// Package app wires configuration, infrastructure and modules into an HTTP
// server. It is the composition root: the only place that knows about every
// module.
package app

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/apikey"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/audit"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/auth"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/invitation"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
	mw "github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/middleware"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/role"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/tenant"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/user"

	_ "github.com/sadhnasagar/multi-tenant-user-management-system/docs/swagger" // generated OpenAPI spec
)

// Deps are the infrastructure dependencies (injected so tests can swap them).
type Deps struct {
	Config  config.Config
	Pool    *pgxpool.Pool
	Redis   *redis.Client
	Mailer  mailer.Sender
	Logger  *slog.Logger
	Metrics *metrics.Metrics
}

// App is the assembled application.
type App struct {
	Router   *gin.Engine
	Resolver *authz.Resolver
	deps     Deps
}

// New builds every module and the router.
func New(d Deps) (*App, error) {
	cfg := d.Config
	if d.Metrics == nil {
		d.Metrics = metrics.New()
	}
	m := d.Metrics
	m.RegisterPool(d.Pool)
	httpx.Setup()

	enc, err := security.NewEncryptor(cfg.Security.DataEncryptionKey)
	if err != nil {
		return nil, err
	}
	hasher := security.NewHasher(cfg.Auth.BcryptCost)
	queries := dbgen.New(d.Pool)
	txm := database.NewTxManager(d.Pool)
	rec := audit.NewRecorder()
	resolver := authz.NewResolver(queries, d.Redis, cfg.Auth.PermissionCacheTTL, m, d.Logger)
	tokens := auth.NewTokenManager(cfg.Auth.JWTSecret, cfg.Auth.JWTPreviousSecret, cfg.Auth.JWTIssuer, cfg.Auth.JWTAudience,
		cfg.Auth.AccessTokenTTL, cfg.Auth.MFATokenTTL)

	// --- modules (handler -> service -> repository) ---
	authSvc := auth.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) auth.Repository { return q }),
		tokens, hasher, enc, resolver, d.Redis, d.Mailer, rec, m, d.Logger, auth.Options{
			RefreshTTL: cfg.Auth.RefreshTokenTTL, MaxLoginAttempts: cfg.Security.MaxLoginAttempts,
			LockoutDuration: cfg.Security.LockoutDuration, PasswordResetTTL: cfg.Security.PasswordResetTTL,
			AppBaseURL: cfg.Mail.AppBaseURL,
		})
	roleSvc := role.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) role.Repository { return q }), resolver, rec)
	userSvc := user.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) user.Repository { return q }), hasher, roleSvc, resolver, rec)
	invSvc := invitation.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) invitation.Repository { return q }),
		roleSvc, resolver, hasher, d.Mailer, rec, m, d.Logger, invitation.Options{TTL: cfg.Security.InvitationTTL, AppBaseURL: cfg.Mail.AppBaseURL})
	tenantSvc := tenant.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) tenant.Repository { return q }),
		hasher, resolver, d.Mailer, rec, d.Logger, tenant.Options{InvitationTTL: cfg.Security.InvitationTTL, AppBaseURL: cfg.Mail.AppBaseURL})
	keySvc := apikey.NewService(queries, database.NewTx(txm, func(q dbgen.Querier) apikey.Repository { return q }), resolver, rec)
	auditSvc := audit.NewService(queries)

	authH := auth.NewHandler(authSvc)
	roleH := role.NewHandler(roleSvc)
	userH := user.NewHandler(userSvc)
	invH := invitation.NewHandler(invSvc)
	tenantH := tenant.NewHandler(tenantSvc)
	keyH := apikey.NewHandler(keySvc)
	auditH := audit.NewHandler(auditSvc)

	// --- router ---
	if cfg.Env != "development" {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	r.HandleMethodNotAllowed = true
	_ = r.SetTrustedProxies(cfg.HTTP.TrustedProxies)
	r.Use(mw.RequestContext(d.Logger), mw.Recovery(), mw.AccessLog(), mw.Metrics(m),
		mw.SecurityHeaders(cfg.IsProduction()), mw.CORS(cfg.HTTP.CORSOrigins), mw.BodyLimit(cfg.HTTP.MaxBodyBytes))
	r.NoRoute(func(c *gin.Context) { httpx.Fail(c, apperr.NotFound("route")) })
	r.NoMethod(func(c *gin.Context) {
		c.AbortWithStatusJSON(http.StatusMethodNotAllowed, errBody(c, "METHOD_NOT_ALLOWED", "method not allowed"))
	})

	r.GET("/healthz", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok"}) })
	r.GET("/readyz", readiness(d.Pool, d.Redis))
	r.GET("/metrics", gin.WrapH(promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})))
	r.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler, ginSwagger.DefaultModelsExpandDepth(1)))
	r.GET("/", func(c *gin.Context) { c.Redirect(http.StatusFound, "/swagger/index.html") })

	rl := mw.NewRateLimiter(d.Redis, m, d.Logger)
	perMin := time.Minute
	byPrincipal := func(c *gin.Context) string {
		p := authz.MustPrincipal(c)
		return p.TenantID.String() + ":" + p.ActorID().String()
	}
	idem := mw.NewIdempotency(d.Redis, d.Logger, byPrincipal)

	api := r.Group("/api/v1")

	// Public endpoints (strict per-IP rate limits against brute force / abuse).
	pub := api.Group("/auth")
	pub.POST("/login", rl.Limit("login", cfg.Security.LoginRateLimit, perMin, mw.ByIP), authH.Login)
	pub.POST("/login/mfa", rl.Limit("login", cfg.Security.LoginRateLimit, perMin, mw.ByIP), authH.LoginMFA)
	pub.POST("/refresh", rl.Limit("refresh", 60, perMin, mw.ByIP), authH.Refresh)
	pub.POST("/password/forgot", rl.Limit("forgot", 5, perMin, mw.ByIP), authH.ForgotPassword)
	pub.POST("/password/reset", rl.Limit("reset", 10, perMin, mw.ByIP), authH.ResetPassword)
	pub.GET("/invitations/:token", rl.Limit("invite", 30, perMin, mw.ByIP), invH.Preview)
	pub.POST("/invitations/accept", rl.Limit("invite", 30, perMin, mw.ByIP), invH.Accept)

	// Authenticated endpoints.
	sec := api.Group("")
	sec.Use(auth.Authenticate(tokens, resolver), rl.Limit("api", cfg.Security.APIRateLimit, perMin, byPrincipal), idem.Middleware())
	req := func(codes ...string) gin.HandlerFunc { return authz.Require(m, codes...) }
	userOnly := authz.RequireUser()

	sec.POST("/auth/logout", userOnly, authH.Logout)
	sec.POST("/auth/switch-tenant", userOnly, authH.SwitchTenant)
	sec.POST("/authz/check", authH.Check)

	me := sec.Group("/me", userOnly)
	me.GET("", authH.Me)
	me.PATCH("", authH.UpdateMe)
	me.PUT("/password", authH.ChangePassword)
	me.GET("/permissions", authH.MyPermissions)
	me.GET("/sessions", authH.ListMySessions)
	me.DELETE("/sessions", authH.RevokeAllMySessions)
	me.DELETE("/sessions/:id", authH.RevokeMySession)
	me.POST("/mfa/setup", authH.SetupMFA)
	me.POST("/mfa/enable", authH.EnableMFA)
	me.POST("/mfa/disable", authH.DisableMFA)

	sec.GET("/tenant", req(authz.TenantRead), tenantH.Current)
	sec.PATCH("/tenant", req(authz.TenantUpdate), tenantH.UpdateCurrent)
	sec.GET("/tenant/stats", req(authz.TenantRead), tenantH.Stats)

	sec.GET("/permissions", req(authz.PermissionRead), roleH.ListPermissions)

	sec.GET("/users", req(authz.UserRead), userH.List)
	sec.POST("/users", req(authz.UserCreate), userH.Create)
	sec.GET("/users/export", req(authz.UserRead), userH.Export)
	sec.POST("/users/import", req(authz.InvitationCreate), invH.Import)
	sec.GET("/users/:id", req(authz.UserRead), userH.Get)
	sec.PATCH("/users/:id", req(authz.UserUpdate), userH.Update)
	sec.DELETE("/users/:id", req(authz.UserDelete), userH.Delete)
	sec.GET("/users/:id/roles", req(authz.UserRead, authz.RoleRead), roleH.UserRoles)
	sec.PUT("/users/:id/roles", req(authz.RoleAssign), roleH.SetUserRoles)
	sec.POST("/users/:id/roles/:roleId", req(authz.RoleAssign), roleH.AssignRole)
	sec.DELETE("/users/:id/roles/:roleId", req(authz.RoleAssign), roleH.UnassignRole)
	sec.GET("/users/:id/sessions", req(authz.SessionRead), authH.ListUserSessions)
	sec.DELETE("/users/:id/sessions", req(authz.SessionDelete), authH.RevokeUserSessions)

	sec.GET("/roles", req(authz.RoleRead), roleH.List)
	sec.POST("/roles", req(authz.RoleCreate), roleH.Create)
	sec.GET("/roles/matrix", req(authz.RoleRead), roleH.Matrix)
	sec.GET("/roles/:id", req(authz.RoleRead), roleH.Get)
	sec.PATCH("/roles/:id", req(authz.RoleUpdate), roleH.Update)
	sec.DELETE("/roles/:id", req(authz.RoleDelete), roleH.Delete)
	sec.PUT("/roles/:id/permissions", req(authz.RoleUpdate), roleH.SetPermissions)
	sec.POST("/roles/:id/clone", req(authz.RoleCreate), roleH.Clone)

	sec.GET("/invitations", req(authz.InvitationRead), invH.List)
	sec.POST("/invitations", req(authz.InvitationCreate), invH.Create)
	sec.DELETE("/invitations/:id", req(authz.InvitationDelete), invH.Revoke)
	sec.POST("/invitations/:id/resend", req(authz.InvitationCreate), invH.Resend)

	keys := sec.Group("/api-keys", userOnly) // a leaked key must not be able to mint keys
	keys.GET("", req(authz.APIKeyRead), keyH.List)
	keys.POST("", req(authz.APIKeyCreate), keyH.Create)
	keys.DELETE("/:id", req(authz.APIKeyDelete), keyH.Revoke)

	sec.GET("/audit-logs", req(authz.AuditRead), auditH.List)
	sec.GET("/audit-logs/export", req(authz.AuditRead), auditH.Export)

	plat := sec.Group("/platform", authz.RequirePlatformAdmin())
	plat.GET("/tenants", tenantH.List)
	plat.POST("/tenants", tenantH.Create)
	plat.GET("/tenants/:id", tenantH.Get)
	plat.PATCH("/tenants/:id", tenantH.PlatformUpdate)
	plat.PUT("/tenants/:id/status", tenantH.SetStatus)
	plat.GET("/users", userH.PlatformList)
	plat.GET("/users/:id", userH.PlatformGet)
	plat.PATCH("/users/:id", userH.PlatformUpdate)
	plat.PUT("/users/:id/password", userH.PlatformSetPassword)
	plat.POST("/users/:id/unlock", userH.PlatformUnlock)
	plat.DELETE("/users/:id", userH.PlatformDelete)
	plat.GET("/audit-logs", auditH.ListPlatform)

	return &App{Router: r, Resolver: resolver, deps: d}, nil
}

// StartJanitor periodically deletes expired refresh tokens and old sessions.
func (a *App) StartJanitor(ctx context.Context) {
	q := dbgen.New(a.deps.Pool)
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rt, err1 := q.DeleteExpiredRefreshTokens(ctx)
				ss, err2 := q.DeleteExpiredSessions(ctx)
				if err1 != nil || err2 != nil {
					a.deps.Logger.Error("janitor failed", "refresh_err", err1, "session_err", err2)
					continue
				}
				a.deps.Logger.Info("janitor cleaned up", "refresh_tokens", rt, "sessions", ss)
			}
		}
	}()
}

func readiness(pool *pgxpool.Pool, rdb *redis.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		checks := gin.H{"database": "ok", "redis": "ok"}
		status := http.StatusOK
		if err := pool.Ping(ctx); err != nil {
			checks["database"], status = "unavailable", http.StatusServiceUnavailable
		}
		if err := rdb.Ping(ctx).Err(); err != nil {
			// Redis is a cache; the API keeps working (slower) without it.
			checks["redis"] = "degraded"
		}
		c.JSON(status, gin.H{"status": map[bool]string{true: "ready", false: "not_ready"}[status == http.StatusOK], "checks": checks})
	}
}

func errBody(c *gin.Context, code, msg string) httpx.ErrorBody {
	return httpx.ErrorBody{Error: httpx.ErrorPayload{Code: code, Message: msg, RequestID: c.GetString(httpx.RequestIDKey)}}
}
