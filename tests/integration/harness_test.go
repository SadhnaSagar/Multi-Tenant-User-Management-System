//go:build integration

// Package integration runs the real HTTP API against real PostgreSQL and
// Redis. By default both are started with testcontainers; set
// TEST_DATABASE_URL and TEST_REDIS_ADDR to reuse running instances.
//
//	go test -tags=integration ./tests/integration/...
package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/app"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/cache"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/mailer"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/seed"
	"github.com/sadhnasagar/multi-tenant-user-management-system/migrations"
)

const demoPassword = "Passw0rd!"

var (
	server *httptest.Server
	mail   *mailer.MemorySender
	pool   *pgxpool.Pool
	rdb    *redis.Client
	seq    atomic.Int64
)

func TestMain(m *testing.M) {
	code, err := setup(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration setup failed:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func setup(m *testing.M) (int, error) {
	ctx := context.Background()
	dbURL, redisAddr := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_REDIS_ADDR")

	if dbURL == "" {
		pg, err := tcpostgres.Run(ctx, "postgres:17-alpine",
			tcpostgres.WithDatabase("usermgmt_test"), tcpostgres.WithUsername("test"), tcpostgres.WithPassword("test"),
			testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(60*time.Second)))
		if err != nil {
			return 0, fmt.Errorf("start postgres: %w", err)
		}
		defer func() { _ = testcontainers.TerminateContainer(pg) }()
		if dbURL, err = pg.ConnectionString(ctx, "sslmode=disable"); err != nil {
			return 0, err
		}
	}
	if redisAddr == "" {
		rc, err := tcredis.Run(ctx, "redis:7-alpine")
		if err != nil {
			return 0, fmt.Errorf("start redis: %w", err)
		}
		defer func() { _ = testcontainers.TerminateContainer(rc) }()
		uri, err := rc.ConnectionString(ctx)
		if err != nil {
			return 0, err
		}
		u, _ := url.Parse(uri)
		redisAddr = u.Host
	}

	cfg := testConfig(dbURL, redisAddr)
	if err := database.Migrate(migrations.FS, cfg.Database.URL, "up"); err != nil {
		return 0, err
	}
	var err error
	if pool, err = database.Connect(ctx, cfg.Database); err != nil {
		return 0, err
	}
	defer pool.Close()
	if rdb, err = cache.Connect(ctx, cfg.Redis); err != nil {
		return 0, err
	}
	defer rdb.Close()
	_ = rdb.FlushDB(ctx).Err()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("TEST_VERBOSE_LOGS") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if err := seed.Run(ctx, pool, cfg, log); err != nil {
		return 0, fmt.Errorf("seed: %w", err)
	}
	mail = mailer.NewMemory()
	a, err := app.New(app.Deps{Config: cfg, Pool: pool, Redis: rdb, Mailer: mail, Logger: log})
	if err != nil {
		return 0, err
	}
	server = httptest.NewServer(a.Router)
	defer server.Close()
	return m.Run(), nil
}

func testConfig(dbURL, redisAddr string) config.Config {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	return config.Config{
		Env: "test", LogLevel: "error",
		HTTP:     config.HTTPConfig{MaxBodyBytes: 5 << 20, CORSOrigins: []string{"http://localhost:3000"}},
		Database: config.DatabaseConfig{URL: dbURL, MaxConns: 20, MinConns: 1, MaxConnLifetime: time.Hour, MaxConnIdleTime: time.Minute},
		Redis:    config.RedisConfig{Addr: redisAddr},
		Auth: config.AuthConfig{
			JWTSecret: []byte("integration-test-secret-0123456789abcdef"), JWTIssuer: "user-management-api",
			JWTAudience: "user-management-clients", AccessTokenTTL: 15 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
			MFATokenTTL: 5 * time.Minute, PermissionCacheTTL: 10 * time.Minute, BcryptCost: 10,
		},
		Security: config.SecurityConfig{
			DataEncryptionKey: mustB64(key), MaxLoginAttempts: 5, LockoutDuration: 15 * time.Minute,
			LoginRateLimit: 1000, APIRateLimit: 100000, PasswordResetTTL: 30 * time.Minute, InvitationTTL: 7 * 24 * time.Hour,
		},
		Mail: config.MailConfig{AppBaseURL: "http://localhost:3000"},
		Seed: config.SeedConfig{PlatformAdminEmail: "admin@platform.local", PlatformAdminPassword: "Admin@12345", DemoPassword: demoPassword},
	}
}

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

type resp struct {
	Status  int
	Body    map[string]any
	Raw     []byte
	Headers http.Header
}

func (r resp) data() map[string]any {
	d, _ := r.Body["data"].(map[string]any)
	return d
}

func (r resp) list() []any {
	d, _ := r.Body["data"].([]any)
	return d
}

func (r resp) errCode() string {
	if e, ok := r.Body["error"].(map[string]any); ok {
		s, _ := e["code"].(string)
		return s
	}
	return ""
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func bearer(tok string) reqOpt      { return withHeader("Authorization", "Bearer "+tok) }
func apiKey(key string) reqOpt      { return withHeader("X-API-Key", key) }

func do(t *testing.T, method, path string, body any, opts ...reqOpt) resp {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, server.URL+"/api/v1"+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	return send(t, req)
}

func send(t *testing.T, req *http.Request) resp {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{Status: res.StatusCode, Raw: raw, Headers: res.Header}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") && len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.Body)
	}
	return out
}

func upload(t *testing.T, path, field, filename string, content []byte, opts ...reqOpt) resp {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, _ := w.CreateFormFile(field, filename)
	_, _ = fw.Write(content)
	_ = w.Close()
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1"+path, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	for _, o := range opts {
		o(req)
	}
	return send(t, req)
}

func expect(t *testing.T, r resp, status int, msg ...string) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("%s: expected status %d, got %d: %s", strings.Join(msg, " "), status, r.Status, string(r.Raw))
	}
}

func expectErr(t *testing.T, r resp, status int, code string) {
	t.Helper()
	expect(t, r, status)
	if r.errCode() != code {
		t.Fatalf("expected error code %s, got %s: %s", code, r.errCode(), string(r.Raw))
	}
}

// ---------------------------------------------------------------------------
// Domain helpers
// ---------------------------------------------------------------------------

type session struct {
	Access, Refresh string
	UserID          string
	TenantID        string
}

func login(t *testing.T, email, password, tenant string) session {
	t.Helper()
	r := do(t, "POST", "/auth/login", map[string]any{"email": email, "password": password, "tenant_code": tenant})
	expect(t, r, 200, "login", email)
	return sessionFrom(t, r.data())
}

func sessionFrom(t *testing.T, d map[string]any) session {
	t.Helper()
	s := session{Access: str(d["access_token"]), Refresh: str(d["refresh_token"])}
	if u, ok := d["user"].(map[string]any); ok {
		s.UserID = str(u["id"])
	}
	if tn, ok := d["tenant"].(map[string]any); ok {
		s.TenantID = str(tn["id"])
	}
	if s.Access == "" {
		t.Fatalf("no access token in %v", d)
	}
	return s
}

func platformAdmin(t *testing.T) session {
	return login(t, "admin@platform.local", "Admin@12345", "")
}

func str(v any) string { s, _ := v.(string); return s }

func uniq(prefix string) string {
	return fmt.Sprintf("%s%d%d", prefix, time.Now().UnixNano()%1_000_000, seq.Add(1))
}

// newTenant creates an isolated organization with an owner (password set) so
// each test can mutate state freely without affecting other tests.
func newTenant(t *testing.T) (code string, owner session) {
	t.Helper()
	pa := platformAdmin(t)
	code = uniq("t")
	ownerEmail := code + "-owner@example.test"
	r := do(t, "POST", "/platform/tenants", map[string]any{
		"name": "Tenant " + code, "code": code,
		"owner": map[string]any{"email": ownerEmail, "full_name": "Owner " + code, "password": demoPassword},
	}, bearer(pa.Access))
	expect(t, r, 201, "create tenant")
	return code, login(t, ownerEmail, demoPassword, code)
}

// createUser creates a user with the given permissions (via a fresh role) and logs them in.
func createUser(t *testing.T, owner session, tenant string, perms ...string) (session, string) {
	t.Helper()
	var roleIDs []string
	if len(perms) > 0 {
		r := do(t, "POST", "/roles", map[string]any{"name": uniq("role"), "permissions": perms}, bearer(owner.Access))
		expect(t, r, 201, "create role")
		roleIDs = []string{str(r.data()["id"])}
	}
	email := uniq("user") + "@example.test"
	r := do(t, "POST", "/users", map[string]any{"email": email, "full_name": "Test User", "password": demoPassword, "role_ids": roleIDs}, bearer(owner.Access))
	expect(t, r, 201, "create user")
	return login(t, email, demoPassword, tenant), email
}

var tokenRe = regexp.MustCompile(`token=([A-Za-z0-9_\-%]+)`)

// tokenFromMail extracts the one-time token from the last e-mail to addr.
func tokenFromMail(t *testing.T, addr string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if msg, ok := mail.Last(addr); ok {
			m := tokenRe.FindStringSubmatch(msg.Text)
			if len(m) == 2 {
				tok, _ := url.QueryUnescape(m[1])
				return tok
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no e-mail with a token for %s", addr)
	return ""
}

func httpGet(u string) (int, error) {
	res, err := http.Get(u)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, nil
}
