package middleware

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/httpx"
)

// Idempotency makes POST requests safe to retry. When a client sends an
// Idempotency-Key header, the first response is stored in Redis (24h) and
// replayed for retries with the same key; the same key with a different
// body is rejected; a retry while the first request is still running gets 409.
// Keys are scoped to the authenticated caller, so callers cannot collide.
type Idempotency struct {
	rdb   *redis.Client
	ttl   time.Duration
	log   *slog.Logger
	scope func(*gin.Context) string
}

func NewIdempotency(rdb *redis.Client, log *slog.Logger, scope func(*gin.Context) string) *Idempotency {
	return &Idempotency{rdb: rdb, ttl: 24 * time.Hour, log: log, scope: scope}
}

type storedResponse struct {
	State       string `json:"state"` // processing | done
	RequestHash string `json:"request_hash"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

type captureWriter struct {
	gin.ResponseWriter
	buf bytes.Buffer
}

func (w *captureWriter) Write(b []byte) (int, error) {
	w.buf.Write(b)
	return w.ResponseWriter.Write(b)
}

func (w *captureWriter) WriteString(s string) (int, error) {
	w.buf.WriteString(s)
	return w.ResponseWriter.WriteString(s)
}

func (i *Idempotency) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		key := c.GetHeader("Idempotency-Key")
		if key == "" || c.Request.Method != http.MethodPost {
			c.Next()
			return
		}
		if len(key) > 128 {
			httpx.Fail(c, apperr.Invalid("Idempotency-Key must be at most 128 characters"))
			return
		}
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			httpx.Fail(c, apperr.BadRequest("could not read request body"))
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
		sum := sha256.Sum256(append([]byte(c.Request.Method+" "+c.FullPath()+"\n"), body...))
		reqHash := hex.EncodeToString(sum[:])
		rkey := "idem:" + i.scope(c) + ":" + key
		ctx := c.Request.Context()

		marker, _ := json.Marshal(storedResponse{State: "processing", RequestHash: reqHash})
		acquired, err := i.rdb.SetNX(ctx, rkey, marker, i.ttl).Result()
		if err != nil {
			i.log.Warn("idempotency store unavailable; processing without it", "error", err)
			c.Next()
			return
		}
		if !acquired {
			raw, err := i.rdb.Get(ctx, rkey).Bytes()
			var prev storedResponse
			if err != nil || json.Unmarshal(raw, &prev) != nil {
				httpx.Fail(c, apperr.Conflict(apperr.CodeIdempotencyBusy, "a request with this Idempotency-Key is being processed"))
				return
			}
			if prev.RequestHash != reqHash {
				httpx.Fail(c, &apperr.Error{Kind: apperr.KindInvalid, Code: apperr.CodeIdempotencyReuse,
					Message: "this Idempotency-Key was already used with a different request"})
				return
			}
			if prev.State != "done" {
				httpx.Fail(c, apperr.Conflict(apperr.CodeIdempotencyBusy, "a request with this Idempotency-Key is being processed"))
				return
			}
			c.Header("Idempotent-Replayed", "true")
			c.Data(prev.Status, prev.ContentType, prev.Body)
			c.Abort()
			return
		}

		cw := &captureWriter{ResponseWriter: c.Writer}
		c.Writer = cw
		c.Next()

		status := cw.Status()
		if status >= 500 {
			// Let the client retry server errors.
			_ = i.rdb.Del(ctx, rkey).Err()
			return
		}
		done, _ := json.Marshal(storedResponse{State: "done", RequestHash: reqHash, Status: status,
			ContentType: cw.Header().Get("Content-Type"), Body: cw.buf.Bytes()})
		if err := i.rdb.Set(ctx, rkey, done, i.ttl).Err(); err != nil {
			i.log.Warn("failed to store idempotent response", "error", err)
		}
	}
}
