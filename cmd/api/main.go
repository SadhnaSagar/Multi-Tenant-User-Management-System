// Command api runs the Multi-Tenant User Management API.
//
//	api            start the HTTP server (default)
//	api migrate up|down
//	api seed       load demo data (idempotent)
//
// @title                       Multi-Tenant User Management API
// @version                     1.0
// @description                 Multi-tenant user management with tenant-scoped JWT auth, rotating refresh tokens, RBAC (resource:action permissions), 2FA, invitations, API keys and audit logs.
// @description                 Tenant isolation: the organization is always taken from the token; resources of other organizations return 404.
// @description                 Errors use one envelope: {"error": {"code", "message", "details", "request_id"}}. 401 = not authenticated, 403 = authenticated but not allowed.
// @contact.name                Sadhna Sagar
// @license.name                MIT
// @BasePath                    /api/v1
// @securityDefinitions.apikey  BearerAuth
// @in                          header
// @name                        Authorization
// @description                 "Bearer <access_token>" from /auth/login
// @securityDefinitions.apikey  ApiKeyAuth
// @in                          header
// @name                        X-API-Key
// @description                 Organization API key (umk_...)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/app"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/cache"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/logger"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/seed"
	"github.com/sadhnasagar/multi-tenant-user-management-system/migrations"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "healthcheck" {
		return healthcheck() // used by the container HEALTHCHECK (image has no shell/curl)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logger.New(cfg.LogLevel, cfg.Env)
	slog.SetDefault(log)

	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "migrate":
		dir := "up"
		if len(args) > 1 {
			dir = args[1]
		}
		if err := database.Migrate(migrations.FS, cfg.Database.URL, dir); err != nil {
			return err
		}
		log.Info("migrations applied", "direction", dir)
		return nil
	case "seed":
		pool, err := database.Connect(ctx, cfg.Database)
		if err != nil {
			return err
		}
		defer pool.Close()
		return seed.Run(ctx, pool, cfg, log)
	case "serve":
		return serve(ctx, cfg, log)
	default:
		return fmt.Errorf("unknown command %q (use serve, migrate up|down, seed)", cmd)
	}
}

func healthcheck() error {
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" || addr[0] == ':' {
		addr = "127.0.0.1" + addr
		if addr == "127.0.0.1" {
			addr += ":8080"
		}
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz") //nolint:gosec,noctx // address comes from our own HTTP_ADDR env var (local loopback probe)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %d", resp.StatusCode)
	}
	return nil
}

func serve(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	if cfg.Database.AutoMigrate {
		if err := database.Migrate(migrations.FS, cfg.Database.URL, "up"); err != nil {
			return err
		}
		log.Info("migrations applied")
	}
	pool, err := database.Connect(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
	rdb, err := cache.Connect(ctx, cfg.Redis)
	if err != nil {
		return err
	}
	defer func() { _ = rdb.Close() }()

	a, err := app.New(app.Deps{Config: cfg, Pool: pool, Redis: rdb, Mailer: mailer.NewSMTP(cfg.Mail, log), Logger: log})
	if err != nil {
		return err
	}
	a.StartJanitor(ctx)

	srv := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           a.Router,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("http server listening", "addr", cfg.HTTP.Addr, "env", cfg.Env, "version", version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	// Graceful shutdown: stop accepting connections, let in-flight requests finish.
	log.Info("shutting down", "timeout", cfg.HTTP.ShutdownTimeout)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	log.Info("server stopped cleanly")
	return nil
}
