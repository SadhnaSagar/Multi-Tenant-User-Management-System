// Package config loads application configuration from environment variables
// (12-factor style) and validates it at startup so misconfiguration fails fast.
package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Env      string // development | production | test
	HTTP     HTTPConfig
	Database DatabaseConfig
	Redis    RedisConfig
	Auth     AuthConfig
	Security SecurityConfig
	Seed     SeedConfig
	LogLevel string
}

type HTTPConfig struct {
	Addr            string
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	MaxBodyBytes    int64
	CORSOrigins     []string
	TrustedProxies  []string
}

type DatabaseConfig struct {
	URL             string
	MaxConns        int32
	MinConns        int32
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
	AutoMigrate     bool
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

type AuthConfig struct {
	JWTSecret          []byte
	JWTPreviousSecret  []byte // accepted for verification during key rotation
	JWTIssuer          string
	JWTAudience        string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	PermissionCacheTTL time.Duration
	BcryptCost         int
}

type SecurityConfig struct {
	LoginRateLimit int // per IP per minute
	APIRateLimit   int // per principal per minute
}

type SeedConfig struct {
	PlatformAdminEmail    string
	PlatformAdminPassword string
	DemoPassword          string
}

func (c Config) IsProduction() bool { return c.Env == "production" }

// Load reads configuration from the environment.
func Load() (Config, error) {
	cfg := Config{
		Env:      str("APP_ENV", "development"),
		LogLevel: str("LOG_LEVEL", "info"),
		HTTP: HTTPConfig{
			Addr:            str("HTTP_ADDR", ":8080"),
			ReadTimeout:     dur("HTTP_READ_TIMEOUT", 10*time.Second),
			WriteTimeout:    dur("HTTP_WRITE_TIMEOUT", 30*time.Second),
			IdleTimeout:     dur("HTTP_IDLE_TIMEOUT", 120*time.Second),
			ShutdownTimeout: dur("HTTP_SHUTDOWN_TIMEOUT", 20*time.Second),
			MaxBodyBytes:    int64(num("HTTP_MAX_BODY_BYTES", 5<<20)),
			CORSOrigins:     list("CORS_ALLOWED_ORIGINS", "http://localhost:3000"),
			TrustedProxies:  list("TRUSTED_PROXIES", ""),
		},
		Database: DatabaseConfig{
			URL:             str("DATABASE_URL", "postgres://app:app@localhost:5432/usermgmt?sslmode=disable"),
			MaxConns:        int32(num("DB_MAX_CONNS", 25)),
			MinConns:        int32(num("DB_MIN_CONNS", 2)),
			MaxConnLifetime: dur("DB_MAX_CONN_LIFETIME", time.Hour),
			MaxConnIdleTime: dur("DB_MAX_CONN_IDLE_TIME", 15*time.Minute),
			AutoMigrate:     boolean("DB_AUTO_MIGRATE", false),
		},
		Redis: RedisConfig{
			Addr:     str("REDIS_ADDR", "localhost:6379"),
			Password: str("REDIS_PASSWORD", ""),
			DB:       num("REDIS_DB", 0),
		},
		Auth: AuthConfig{
			JWTSecret:          []byte(str("JWT_SECRET", "")),
			JWTPreviousSecret:  []byte(str("JWT_PREVIOUS_SECRET", "")),
			JWTIssuer:          str("JWT_ISSUER", "user-management-api"),
			JWTAudience:        str("JWT_AUDIENCE", "user-management-clients"),
			AccessTokenTTL:     dur("ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshTokenTTL:    dur("REFRESH_TOKEN_TTL", 7*24*time.Hour),
			PermissionCacheTTL: dur("PERMISSION_CACHE_TTL", 10*time.Minute),
			BcryptCost:         num("BCRYPT_COST", 12),
		},
		Security: SecurityConfig{
			LoginRateLimit: num("LOGIN_RATE_LIMIT_PER_MIN", 20),
			APIRateLimit:   num("API_RATE_LIMIT_PER_MIN", 1200),
		},
		Seed: SeedConfig{
			PlatformAdminEmail:    str("SEED_PLATFORM_ADMIN_EMAIL", "admin@platform.local"),
			PlatformAdminPassword: str("SEED_PLATFORM_ADMIN_PASSWORD", "Admin@12345"),
			DemoPassword:          str("SEED_DEMO_PASSWORD", "Passw0rd!"),
		},
	}

	return cfg, cfg.validate()
}

func (c Config) validate() error {
	var errs []string
	if len(c.Auth.JWTSecret) < 32 {
		errs = append(errs, "JWT_SECRET must be at least 32 bytes")
	}
	if c.Auth.BcryptCost < 10 || c.Auth.BcryptCost > 15 {
		errs = append(errs, "BCRYPT_COST must be between 10 and 15")
	}
	if c.Auth.AccessTokenTTL <= 0 || c.Auth.RefreshTokenTTL <= c.Auth.AccessTokenTTL {
		errs = append(errs, "REFRESH_TOKEN_TTL must be greater than ACCESS_TOKEN_TTL")
	}
	if c.Database.MaxConns < c.Database.MinConns {
		errs = append(errs, "DB_MAX_CONNS must be >= DB_MIN_CONNS")
	}
	if len(errs) > 0 {
		return errors.New("invalid configuration: " + strings.Join(errs, "; "))
	}
	return nil
}

func str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func num(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func boolean(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func dur(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func list(key, def string) []string {
	raw := str(key, def)
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
