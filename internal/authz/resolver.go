package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Resolver answers "is this caller still allowed in, and what may they do?"
// on every request. Results are cached in Redis and invalidated by bumping a
// per-tenant version number: any role, permission, assignment, membership or
// tenant-status change increments authz:ver:{tenant}, which changes every
// cache key of that tenant at once (O(1) invalidation, no key scans).
// If Redis is unavailable the resolver falls back to PostgreSQL, so the
// system degrades in latency, never in correctness.
type Resolver struct {
	db         dbgen.Querier
	rdb        *redis.Client
	permTTL    time.Duration
	stateTTL   time.Duration
	sessionTTL time.Duration
	m          *metrics.Metrics
	log        *slog.Logger
}

func NewResolver(db dbgen.Querier, rdb *redis.Client, permTTL time.Duration, m *metrics.Metrics, log *slog.Logger) *Resolver {
	return &Resolver{db: db, rdb: rdb, permTTL: permTTL, stateTTL: time.Minute, sessionTTL: time.Minute, m: m, log: log}
}

var (
	ErrSessionRevoked  = errors.New("session revoked or expired")
	ErrTenantSuspended = errors.New("tenant suspended")
	ErrNoAccess        = errors.New("membership or user inactive")
)

func versionKey(tenantID uuid.UUID) string { return "authz:ver:" + tenantID.String() }

func (r *Resolver) version(ctx context.Context, tenantID uuid.UUID) (int64, bool) {
	v, err := r.rdb.Get(ctx, versionKey(tenantID)).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, true
	}
	if err != nil {
		r.cacheError("version", err)
		return 0, false
	}
	return v, true
}

// Invalidate drops every cached authorization decision of a tenant.
func (r *Resolver) Invalidate(ctx context.Context, tenantID uuid.UUID) {
	if err := r.rdb.Incr(ctx, versionKey(tenantID)).Err(); err != nil {
		// Worst case: stale permissions until the cache TTL expires.
		r.log.Error("authz cache invalidation failed", "tenant_id", tenantID, "error", err)
	}
}

// Permissions returns the effective permissions of a user in a tenant.
func (r *Resolver) Permissions(ctx context.Context, tenantID, userID uuid.UUID) (PermissionSet, error) {
	ver, ok := r.version(ctx, tenantID)
	key := fmt.Sprintf("authz:perms:%s:%d:%s", tenantID, ver, userID)
	if ok {
		if raw, err := r.rdb.Get(ctx, key).Bytes(); err == nil {
			var codes []string
			if json.Unmarshal(raw, &codes) == nil {
				r.m.PermissionCache.WithLabelValues("hit").Inc()
				return NewPermissionSet(codes...), nil
			}
		} else if !errors.Is(err, redis.Nil) {
			r.cacheError("perms", err)
			ok = false
		}
	}
	r.m.PermissionCache.WithLabelValues("miss").Inc()
	codes, err := r.db.GetUserPermissionCodes(ctx, dbgen.GetUserPermissionCodesParams{TenantID: tenantID, UserID: userID})
	if err != nil {
		return nil, fmt.Errorf("load permissions: %w", err)
	}
	if ok {
		raw, _ := json.Marshal(codes)
		if err := r.rdb.Set(ctx, key, raw, r.permTTL).Err(); err != nil {
			r.cacheError("perms_set", err)
		}
	}
	return NewPermissionSet(codes...), nil
}

// CheckMembership verifies that the tenant is active and the user is still
// an active member. Cached for a short time and invalidated with the tenant
// version, so suspensions and removals take effect immediately.
func (r *Resolver) CheckMembership(ctx context.Context, tenantID, userID uuid.UUID) error {
	ver, ok := r.version(ctx, tenantID)
	key := fmt.Sprintf("authz:state:%s:%d:%s", tenantID, ver, userID)
	if ok {
		v, err := r.rdb.Get(ctx, key).Result()
		if err == nil {
			return stateError(v)
		}
		if !errors.Is(err, redis.Nil) {
			r.cacheError("state", err)
			ok = false
		}
	}
	state := "ok"
	row, err := r.db.GetPrincipalState(ctx, dbgen.GetPrincipalStateParams{UserID: userID, TenantID: tenantID})
	switch {
	case database.IsNoRows(err):
		state = "no_access"
	case err != nil:
		return fmt.Errorf("load principal state: %w", err)
	case row.TenantStatus != "active":
		state = "suspended"
	case row.MembershipDeleted || row.MembershipStatus != "active" || row.UserDeleted || row.UserStatus != "active":
		state = "no_access"
	}
	if ok {
		if err := r.rdb.Set(ctx, key, state, r.stateTTL).Err(); err != nil {
			r.cacheError("state_set", err)
		}
	}
	return stateError(state)
}

func stateError(v string) error {
	switch v {
	case "ok":
		return nil
	case "suspended":
		return ErrTenantSuspended
	default:
		return ErrNoAccess
	}
}

func sessionKey(id uuid.UUID) string { return "authz:sess:" + id.String() }

// CheckSession verifies that a session has not been revoked (logout, forced
// logout, password change, refresh-token reuse) or expired.
func (r *Resolver) CheckSession(ctx context.Context, sessionID uuid.UUID) error {
	v, err := r.rdb.Get(ctx, sessionKey(sessionID)).Result()
	if err == nil {
		if v == "1" {
			return nil
		}
		return ErrSessionRevoked
	}
	cacheOK := errors.Is(err, redis.Nil)
	if !cacheOK {
		r.cacheError("session", err)
	}
	s, err := r.db.GetSession(ctx, sessionID)
	if database.IsNoRows(err) {
		return ErrSessionRevoked
	}
	if err != nil {
		return fmt.Errorf("load session: %w", err)
	}
	active := s.RevokedAt == nil && s.ExpiresAt.After(time.Now())
	if cacheOK {
		val := "0"
		if active {
			val = "1"
		}
		_ = r.rdb.Set(ctx, sessionKey(sessionID), val, r.sessionTTL).Err()
	}
	if !active {
		return ErrSessionRevoked
	}
	return nil
}

// MarkSessionsRevoked makes revocations visible to the auth middleware
// immediately instead of after the session cache TTL.
func (r *Resolver) MarkSessionsRevoked(ctx context.Context, ids ...uuid.UUID) {
	if len(ids) == 0 {
		return
	}
	pipe := r.rdb.Pipeline()
	for _, id := range ids {
		pipe.Set(ctx, sessionKey(id), "0", r.sessionTTL)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		r.log.Error("mark sessions revoked failed", "error", err)
	}
}

// AuthorizeSession is the hot path executed on every user request. It checks
// session revocation, tenant/membership state and loads permissions using
// two pipelined Redis round trips in the common (cached) case:
//
//  1. GET authz:ver:{tenant}, GET authz:sess:{sid}
//  2. GET authz:state:{tenant}:{ver}:{user}, GET authz:perms:{tenant}:{ver}:{user}
//
// Anything missing is loaded from PostgreSQL and written back.
func (r *Resolver) AuthorizeSession(ctx context.Context, tenantID, userID, sessionID uuid.UUID) (PermissionSet, error) {
	pipe := r.rdb.Pipeline()
	verCmd := pipe.Get(ctx, versionKey(tenantID))
	sessCmd := pipe.Get(ctx, sessionKey(sessionID))
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		r.cacheError("authorize", err)
		return r.authorizeFromDB(ctx, tenantID, userID, sessionID)
	}
	switch v, err := sessCmd.Result(); {
	case err == nil && v != "1":
		return nil, ErrSessionRevoked
	case errors.Is(err, redis.Nil):
		if err := r.CheckSession(ctx, sessionID); err != nil {
			return nil, err
		}
	}
	ver, _ := verCmd.Int64() // missing key = version 0

	stateKey := fmt.Sprintf("authz:state:%s:%d:%s", tenantID, ver, userID)
	permKey := fmt.Sprintf("authz:perms:%s:%d:%s", tenantID, ver, userID)
	vals, err := r.rdb.MGet(ctx, stateKey, permKey).Result()
	if err != nil {
		r.cacheError("authorize", err)
		return r.authorizeFromDB(ctx, tenantID, userID, sessionID)
	}
	if s, ok := vals[0].(string); ok {
		if err := stateError(s); err != nil {
			return nil, err
		}
	} else if err := r.CheckMembership(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	if p, ok := vals[1].(string); ok {
		var codes []string
		if json.Unmarshal([]byte(p), &codes) == nil {
			r.m.PermissionCache.WithLabelValues("hit").Inc()
			return NewPermissionSet(codes...), nil
		}
	}
	return r.Permissions(ctx, tenantID, userID)
}

func (r *Resolver) authorizeFromDB(ctx context.Context, tenantID, userID, sessionID uuid.UUID) (PermissionSet, error) {
	if err := r.CheckSession(ctx, sessionID); err != nil {
		return nil, err
	}
	if err := r.CheckMembership(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	return r.Permissions(ctx, tenantID, userID)
}

// ---------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------

type cachedAPIKey struct {
	ID          uuid.UUID  `json:"id"`
	TenantID    uuid.UUID  `json:"tenant_id"`
	Name        string     `json:"name"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Revoked     bool       `json:"revoked"`
	TenantOK    bool       `json:"tenant_ok"`
	Version     int64      `json:"version"`
	Permissions []string   `json:"permissions"`
}

var ErrInvalidAPIKey = errors.New("invalid api key")

func apiKeyCacheKey(hash string) string { return "authz:apikey:" + hash }

// ResolveAPIKey authenticates an API key by the hash of its secret.
func (r *Resolver) ResolveAPIKey(ctx context.Context, keyHash string) (Principal, error) {
	var ck cachedAPIKey
	found := false
	if raw, err := r.rdb.Get(ctx, apiKeyCacheKey(keyHash)).Bytes(); err == nil && json.Unmarshal(raw, &ck) == nil {
		if ver, ok := r.version(ctx, ck.TenantID); ok && ver == ck.Version {
			found = true
			r.m.PermissionCache.WithLabelValues("hit").Inc()
		}
	}
	if !found {
		r.m.PermissionCache.WithLabelValues("miss").Inc()
		k, err := r.db.GetAPIKeyByHash(ctx, keyHash)
		if database.IsNoRows(err) {
			return Principal{}, ErrInvalidAPIKey
		}
		if err != nil {
			return Principal{}, fmt.Errorf("load api key: %w", err)
		}
		codes, err := r.db.ListAPIKeyPermissionCodes(ctx, k.ID)
		if err != nil {
			return Principal{}, fmt.Errorf("load api key permissions: %w", err)
		}
		ver, _ := r.version(ctx, k.TenantID)
		ck = cachedAPIKey{ID: k.ID, TenantID: k.TenantID, Name: k.Name, ExpiresAt: k.ExpiresAt,
			Revoked: k.RevokedAt != nil, TenantOK: k.TenantStatus == "active", Version: ver, Permissions: codes}
		raw, _ := json.Marshal(ck)
		_ = r.rdb.Set(ctx, apiKeyCacheKey(keyHash), raw, r.permTTL).Err()
	}
	if ck.Revoked || (ck.ExpiresAt != nil && ck.ExpiresAt.Before(time.Now())) {
		return Principal{}, ErrInvalidAPIKey
	}
	if !ck.TenantOK {
		return Principal{}, ErrTenantSuspended
	}
	// Record usage (throttled in SQL to one write per minute per key).
	go func(id uuid.UUID) {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = r.db.TouchAPIKey(c, id)
	}(ck.ID)
	return Principal{
		Type: ActorAPIKey, APIKeyID: ck.ID, Email: "apikey:" + ck.Name, TenantID: ck.TenantID,
		Scope: ScopeTenant, Permissions: NewPermissionSet(ck.Permissions...),
	}, nil
}

// ForgetAPIKey removes a key from the cache (on revocation).
func (r *Resolver) ForgetAPIKey(ctx context.Context, keyHash string) {
	_ = r.rdb.Del(ctx, apiKeyCacheKey(keyHash)).Err()
}

func (r *Resolver) cacheError(op string, err error) {
	r.m.PermissionCache.WithLabelValues("error").Inc()
	r.log.Warn("authz cache unavailable, falling back to database", "op", op, "error", err)
}
