package middleware

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
)

// RateLimiter is a Redis fixed-window counter shared by every API instance,
// so limits hold when the API is scaled horizontally.
type RateLimiter struct {
	rdb *redis.Client
	m   *metrics.Metrics
	log *slog.Logger
}

func NewRateLimiter(rdb *redis.Client, m *metrics.Metrics, log *slog.Logger) *RateLimiter {
	return &RateLimiter{rdb: rdb, m: m, log: log}
}

// Atomic INCR + EXPIRE (on first hit) and TTL lookup in one round trip.
var incrScript = redis.NewScript(`
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('PTTL', KEYS[1])}
`)

// Allow increments the counter for key and reports whether the request is
// within limit, plus remaining quota and time until reset.
func (rl *RateLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, time.Duration) {
	res, err := incrScript.Run(ctx, rl.rdb, []string{"rl:" + key}, window.Milliseconds()).Int64Slice()
	if err != nil || len(res) != 2 {
		// Fail open: an unavailable cache must not take the API down.
		rl.log.Warn("rate limiter unavailable; allowing request", "error", err)
		return true, limit, window
	}
	remaining := limit - int(res[0])
	if remaining < 0 {
		remaining = 0
	}
	return int(res[0]) <= limit, remaining, time.Duration(res[1]) * time.Millisecond
}

// Limit returns middleware enforcing limit requests per window for the key
// produced by keyFn (empty key = not limited).
func (rl *RateLimiter) Limit(name string, limit int, window time.Duration, keyFn func(*gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if limit <= 0 {
			c.Next()
			return
		}
		k := keyFn(c)
		if k == "" {
			c.Next()
			return
		}
		ok, remaining, reset := rl.Allow(c.Request.Context(), name+":"+k, limit, window)
		c.Header("X-RateLimit-Limit", strconv.Itoa(limit))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(remaining))
		if !ok {
			rl.m.RateLimited.WithLabelValues(name).Inc()
			secs := int(reset.Seconds()) + 1
			c.Header("Retry-After", strconv.Itoa(secs))
			httpx.Fail(c, apperr.RateLimited("too many requests; retry in "+strconv.Itoa(secs)+"s"))
			return
		}
		c.Next()
	}
}

// ByIP keys on the client IP (honours TRUSTED_PROXIES via gin).
func ByIP(c *gin.Context) string { return c.ClientIP() }
