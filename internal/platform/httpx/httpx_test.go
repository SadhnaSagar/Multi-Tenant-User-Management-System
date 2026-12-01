package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/apperr"
)

func TestPageQuery_Normalize(t *testing.T) {
	q := PageQuery{}.Normalize()
	if q.Page != 1 || q.Limit != DefaultPageSize || q.Offset() != 0 {
		t.Fatalf("defaults wrong: %+v", q)
	}
	q = PageQuery{Page: 3, Limit: 500}.Normalize()
	if q.Limit != MaxPageSize || q.Offset() != 200 {
		t.Fatalf("clamping wrong: %+v offset=%d", q, q.Offset())
	}
	p := NewPage([]int{1, 2}, PageQuery{Page: 1, Limit: 2}, 5)
	if p.Pagination.TotalPages != 3 {
		t.Fatalf("total pages = %d", p.Pagination.TotalPages)
	}
	if empty := NewPage[int](nil, PageQuery{Page: 1, Limit: 2}, 0); empty.Data == nil {
		t.Fatal("empty page must serialise as [] not null")
	}
}

func TestStatusMapping(t *testing.T) {
	cases := map[apperr.Kind]int{
		apperr.KindInvalid: 400, apperr.KindUnauthenticated: 401, apperr.KindForbidden: 403,
		apperr.KindNotFound: 404, apperr.KindConflict: 409, apperr.KindPreconditionFailed: 412,
		apperr.KindLocked: 423, apperr.KindRateLimited: 429, apperr.KindInternal: 500,
	}
	for k, want := range cases {
		if got := StatusFor(k); got != want {
			t.Errorf("StatusFor(%d) = %d, want %d", k, got, want)
		}
	}
}

func TestIfMatchAndVersionTag(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for header, want := range map[string]string{`"v3.1"`: "v3.1", `W/"v3"`: "v3", "*": "", "": ""} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPatch, "/", nil)
		c.Request.Header.Set("If-Match", header)
		got, _ := IfMatch(c)
		if got != want {
			t.Errorf("IfMatch(%q) = %q, want %q", header, got, want)
		}
	}
	if VersionTag(3, 1) != "v3.1" {
		t.Fatal(VersionTag(3, 1))
	}
}

func TestLikeEscape(t *testing.T) {
	if LikeEscape("  ") != nil {
		t.Fatal("blank search should be nil")
	}
	if got := *LikeEscape(`50%_off\`); got != `50\%\_off\\` {
		t.Fatalf("got %q", got)
	}
}

func TestFail_WritesEnvelope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set(RequestIDKey, "req-123")
	Fail(c, apperr.NotFound("user"))
	if w.Code != 404 || w.Body.String() != `{"error":{"code":"NOT_FOUND","message":"user not found","request_id":"req-123"}}` {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
}
