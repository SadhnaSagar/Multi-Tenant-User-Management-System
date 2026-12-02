// Package middleware contains cross-cutting HTTP middleware: request ids,
// structured access logs, panic recovery, security headers, CORS, body size
// limits, Prometheus metrics, rate limiting and idempotency keys.
package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/logger"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/metrics"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/reqctx"
)

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

// RequestContext assigns a request id (or accepts a sane X-Request-ID from
// an upstream proxy), and puts id, client IP, user agent and a request-scoped
// logger into the context.
func RequestContext(base *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		rid := c.GetHeader("X-Request-ID")
		if !validRequestID.MatchString(rid) {
			rid = uuid.NewString()
		}
		c.Set(httpx.RequestIDKey, rid)
		c.Header("X-Request-ID", rid)
		ctx := reqctx.With(c.Request.Context(), reqctx.Meta{RequestID: rid, IP: c.ClientIP(), UserAgent: c.Request.UserAgent()})
		ctx = logger.WithContext(ctx, base.With("request_id", rid))
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// AccessLog writes one structured log line per request.
func AccessLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		status := c.Writer.Status()
		l := logger.FromContext(c.Request.Context())
		attrs := []any{
			"method", c.Request.Method, "route", c.FullPath(), "path", c.Request.URL.Path,
			"status", status, "latency_ms", float64(time.Since(start).Microseconds()) / 1000,
			"client_ip", c.ClientIP(), "bytes", c.Writer.Size(),
		}
		switch {
		case status >= 500:
			l.Error("http request", attrs...)
		case status >= 400:
			l.Warn("http request", attrs...)
		case c.FullPath() == "/healthz" || c.FullPath() == "/readyz" || c.FullPath() == "/metrics":
			l.Debug("http request", attrs...)
		default:
			l.Info("http request", attrs...)
		}
	}
}

// Recovery converts panics into a 500 with the standard error body.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if r := recover(); r != nil {
				logger.FromContext(c.Request.Context()).Error("panic recovered", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				httpx.Fail(c, apperr.Internal(fmt.Errorf("panic: %v", r)))
			}
		}()
		c.Next()
	}
}

// SecurityHeaders sets conservative defaults for an API.
func SecurityHeaders(hsts bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if c.FullPath() != "/swagger/*any" {
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		}
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if c.Request.Method != http.MethodGet || c.FullPath() != "/swagger/*any" {
			h.Set("Cache-Control", "no-store")
		}
		c.Next()
	}
}

// CORS allows browser clients from configured origins only.
func CORS(origins []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && (slices.Contains(origins, origin) || slices.Contains(origins, "*")) {
			h := c.Writer.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Request-ID, If-Match, Idempotency-Key")
			h.Set("Access-Control-Expose-Headers", "ETag, X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After, Idempotent-Replayed")
			h.Set("Access-Control-Max-Age", "600")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// BodyLimit caps request bodies to protect memory.
func BodyLimit(max int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > max {
			httpx.Fail(c, &apperr.Error{Kind: apperr.KindInvalid, Code: "PAYLOAD_TOO_LARGE",
				Message: "request body too large (max " + strconv.FormatInt(max, 10) + " bytes)"})
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, max)
		c.Next()
	}
}

// Metrics records request counts, latency and in-flight requests. Labels use
// the route template (not the raw path) to keep cardinality bounded.
func Metrics(m *metrics.Metrics) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		m.HTTPInFlight.Inc()
		c.Next()
		m.HTTPInFlight.Dec()
		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		m.HTTPRequests.WithLabelValues(c.Request.Method, route, strconv.Itoa(c.Writer.Status())).Inc()
		m.HTTPDuration.WithLabelValues(c.Request.Method, route).Observe(time.Since(start).Seconds())
	}
}
