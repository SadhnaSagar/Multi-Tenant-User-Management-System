package httpx

import (
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
)

// FieldError describes one invalid field in a request body.
type FieldError struct {
	Field   string `json:"field" example:"email"`
	Rule    string `json:"rule" example:"email"`
	Message string `json:"message" example:"must be a valid e-mail address"`
}

// Setup configures gin's validator to report JSON field names and to reject
// unknown JSON fields (catches client typos early).
func Setup() {
	binding.EnableDecoderDisallowUnknownFields = true
	if v, ok := binding.Validator.Engine().(*validator.Validate); ok {
		v.RegisterTagNameFunc(func(f reflect.StructField) string {
			name := strings.SplitN(f.Tag.Get("json"), ",", 2)[0]
			if name == "-" {
				return ""
			}
			if name == "" {
				name = strings.SplitN(f.Tag.Get("form"), ",", 2)[0]
			}
			return name
		})
		_ = v.RegisterValidation("slug", func(fl validator.FieldLevel) bool {
			return slugRe.MatchString(fl.Field().String())
		})
	}
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$`)

// BindJSON decodes and validates the request body.
func BindJSON(c *gin.Context, dst any) error {
	if err := c.ShouldBindJSON(dst); err != nil {
		return translateBindError(err)
	}
	return nil
}

// BindQuery decodes and validates query parameters.
func BindQuery(c *gin.Context, dst any) error {
	if err := c.ShouldBindQuery(dst); err != nil {
		return translateBindError(err)
	}
	return nil
}

func translateBindError(err error) error {
	var verrs validator.ValidationErrors
	if errors.As(err, &verrs) {
		details := make([]FieldError, 0, len(verrs))
		for _, fe := range verrs {
			details = append(details, FieldError{Field: fe.Field(), Rule: fe.Tag(), Message: messageFor(fe)})
		}
		return apperr.Invalid("request validation failed").WithDetails(details)
	}
	if errors.Is(err, io.EOF) {
		return apperr.BadRequest("request body is required")
	}
	return apperr.BadRequest("malformed request: " + err.Error())
}

func messageFor(fe validator.FieldError) string {
	switch fe.Tag() {
	case "required":
		return "is required"
	case "email":
		return "must be a valid e-mail address"
	case "min":
		return fmt.Sprintf("must be at least %s characters/items", fe.Param())
	case "max":
		return fmt.Sprintf("must be at most %s characters/items", fe.Param())
	case "oneof":
		return "must be one of: " + fe.Param()
	case "uuid", "uuid4":
		return "must be a valid UUID"
	case "len":
		return "must have length " + fe.Param()
	case "gte":
		return "must be >= " + fe.Param()
	case "lte":
		return "must be <= " + fe.Param()
	case "numeric":
		return "must be numeric"
	case "slug":
		return "may contain only lowercase letters, digits and hyphens (3-50 chars)"
	default:
		return "failed rule " + fe.Tag()
	}
}

// ParamUUID parses a path parameter. An invalid id is reported as 404 so
// probing for ids reveals nothing (a malformed id cannot exist anyway).
func ParamUUID(c *gin.Context, name, resource string) (uuid.UUID, error) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		return uuid.Nil, apperr.NotFound(resource)
	}
	return id, nil
}

// ---------------------------------------------------------------------------
// Offset pagination
// ---------------------------------------------------------------------------

const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

type PageQuery struct {
	Page  int `form:"page" binding:"omitempty,gte=1" example:"1"`
	Limit int `form:"limit" binding:"omitempty,gte=1,lte=100" example:"20"`
}

func (p PageQuery) Normalize() PageQuery {
	if p.Page < 1 {
		p.Page = 1
	}
	if p.Limit < 1 {
		p.Limit = DefaultPageSize
	}
	if p.Limit > MaxPageSize {
		p.Limit = MaxPageSize
	}
	return p
}

func (p PageQuery) Offset() int32 { return int32((p.Page - 1) * p.Limit) }
func (p PageQuery) Lim() int32    { return int32(p.Limit) }

type Pagination struct {
	Page       int   `json:"page" example:"1"`
	Limit      int   `json:"limit" example:"20"`
	Total      int64 `json:"total" example:"57"`
	TotalPages int   `json:"total_pages" example:"3"`
}

type PageResponse[T any] struct {
	Data       []T        `json:"data"`
	Pagination Pagination `json:"pagination"`
}

func NewPage[T any](items []T, q PageQuery, total int64) PageResponse[T] {
	if items == nil {
		items = []T{}
	}
	return PageResponse[T]{
		Data: items,
		Pagination: Pagination{
			Page: q.Page, Limit: q.Limit, Total: total,
			TotalPages: int(math.Ceil(float64(total) / float64(q.Limit))),
		},
	}
}

// CursorResponse is used for append-only, very large collections (audit logs).
type CursorResponse[T any] struct {
	Data       []T    `json:"data"`
	NextCursor string `json:"next_cursor,omitempty" example:"10342"`
}

// ---------------------------------------------------------------------------
// Optimistic locking (ETag / If-Match)
// ---------------------------------------------------------------------------

// SetETag sets a strong ETag for a versioned resource.
func SetETag(c *gin.Context, tag string) { c.Header("ETag", `"`+tag+`"`) }

// IfMatch returns the client's expected ETag (without quotes), if any.
// "*" means "any version" and is treated as absent.
func IfMatch(c *gin.Context) (string, bool) {
	v := strings.TrimSpace(c.GetHeader("If-Match"))
	v = strings.TrimPrefix(v, "W/")
	v = strings.Trim(v, `"`)
	if v == "" || v == "*" {
		return "", false
	}
	return v, true
}

// VersionTag renders an ETag from one or more row versions.
func VersionTag(versions ...int32) string {
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = strconv.Itoa(int(v))
	}
	return "v" + strings.Join(parts, ".")
}

// ParseTime parses an optional RFC3339 timestamp.
func ParseTime(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, apperr.Invalid("timestamps must be RFC3339, e.g. 2026-01-31T00:00:00Z")
	}
	return &t, nil
}

// LikeEscape escapes LIKE wildcards in user-supplied search terms.
func LikeEscape(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	out := r.Replace(s)
	return &out
}

// OptString returns nil for empty strings.
func OptString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
