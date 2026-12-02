//go:build integration

package integration

import (
	"testing"
)

func TestUsers_CRUD_Pagination_Filtering(t *testing.T) {
	_, owner := newTenant(t)
	B := bearer(owner.Access)
	for i := 0; i < 5; i++ {
		expect(t, do(t, "POST", "/users", map[string]any{"email": uniq("pg") + "@example.test", "full_name": "Paging User", "password": demoPassword}, B), 201)
	}
	r := do(t, "GET", "/users?limit=2&page=2&search=paging&sort=email", nil, B)
	expect(t, r, 200)
	pg := r.Body["pagination"].(map[string]any)
	if pg["total"].(float64) != 5 || pg["total_pages"].(float64) != 3 || len(r.list()) != 2 {
		t.Fatalf("unexpected pagination: %v (%d items)", pg, len(r.list()))
	}
	expectErr(t, do(t, "GET", "/users?limit=1000", nil, B), 400, "VALIDATION_ERROR")
	expectErr(t, do(t, "GET", "/users?status=bogus", nil, B), 400, "VALIDATION_ERROR")

	// Weak password and duplicate e-mail are rejected with clear codes.
	expectErr(t, do(t, "POST", "/users", map[string]any{"email": uniq("w") + "@example.test", "full_name": "W", "password": "short"}, B), 400, "WEAK_PASSWORD")
	// An existing account is added as a member (one user, many tenants); adding twice is a conflict.
	expect(t, do(t, "POST", "/users", map[string]any{"email": "manager@neosofttech.test", "full_name": "Dup"}, B), 201)
	expectErr(t, do(t, "POST", "/users", map[string]any{"email": "manager@neosofttech.test", "full_name": "Dup"}, B), 409, "ALREADY_MEMBER")

	// Disable → filtered, cannot log in to this tenant.
	u := r.list()[0].(map[string]any)
	id := str(u["id"])
	expect(t, do(t, "PATCH", "/users/"+id, map[string]any{"status": "disabled"}, B), 200)
	dis := do(t, "GET", "/users?status=disabled", nil, B).list()
	if len(dis) != 1 || str(dis[0].(map[string]any)["id"]) != id {
		t.Fatalf("status filter failed: %v", dis)
	}
}

func TestAuditLog_RecordsActorActionTarget(t *testing.T) {
	code, owner := newTenant(t)
	u, _ := createUser(t, owner, code, "user:read")
	expect(t, do(t, "PATCH", "/users/"+u.UserID, map[string]any{"full_name": "Renamed"}, bearer(owner.Access)), 200)
	r := do(t, "GET", "/audit-logs?action=user.updated&target_id="+u.UserID, nil, bearer(owner.Access))
	expect(t, r, 200)
	if len(r.list()) != 1 {
		t.Fatalf("expected 1 user.updated entry, got %d", len(r.list()))
	}
	e := r.list()[0].(map[string]any)
	actor := e["actor"].(map[string]any)
	if str(actor["id"]) != owner.UserID || str(e["request_id"]) == "" || e["metadata"].(map[string]any)["changes"] == nil {
		t.Fatalf("incomplete audit entry: %v", e)
	}
	// Cursor pagination.
	p1 := do(t, "GET", "/audit-logs?limit=2", nil, bearer(owner.Access))
	cur := str(p1.Body["next_cursor"])
	if cur == "" {
		t.Fatal("expected next_cursor")
	}
	p2 := do(t, "GET", "/audit-logs?limit=2&cursor="+cur, nil, bearer(owner.Access))
	if str(p2.list()[0].(map[string]any)["id"]) == str(p1.list()[0].(map[string]any)["id"]) {
		t.Fatal("cursor did not advance")
	}
}

func TestHealthAndDocs(t *testing.T) {
	for _, p := range []string{"/healthz", "/readyz", "/metrics", "/swagger/doc.json"} {
		res, err := httpGet(server.URL + p)
		if err != nil || res != 200 {
			t.Fatalf("%s: %v %d", p, err, res)
		}
	}
}

func TestUsers_ExistingAccountJoinsSecondTenant(t *testing.T) {
	codeA, ownerA := newTenant(t)
	codeB, ownerB := newTenant(t)
	_, email := createUser(t, ownerA, codeA)
	// Tenant B adds the same person: no new account, existing password still works.
	r := do(t, "POST", "/users", map[string]any{"email": email, "full_name": "ignored", "password": "Ignored-Pass1"}, bearer(ownerB.Access))
	expect(t, r, 201)
	s := login(t, email, demoPassword, codeB)
	me := do(t, "GET", "/me", nil, bearer(s.Access)).data()
	if len(me["memberships"].([]any)) != 2 {
		t.Fatalf("expected 2 memberships, got %v", me["memberships"])
	}
	// Removing them from B leaves A intact.
	expect(t, do(t, "DELETE", "/users/"+s.UserID, nil, bearer(ownerB.Access)), 204)
	login(t, email, demoPassword, codeA)
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": email, "password": demoPassword, "tenant_code": codeB}), 401, "INVALID_CREDENTIALS")
}

func TestPlatform_CreateTenantOwnerRules(t *testing.T) {
	pa := platformAdmin(t)
	code := uniq("own")
	expectErr(t, do(t, "POST", "/platform/tenants", map[string]any{"name": "No Password", "code": code, "owner": map[string]any{"email": code + "@example.test"}}, bearer(pa.Access)), 400, "VALIDATION_ERROR")
	r := do(t, "POST", "/platform/tenants", map[string]any{"name": "Existing Owner", "code": code, "owner": map[string]any{"email": "owner@airtel.test"}}, bearer(pa.Access))
	expect(t, r, 201)
	if r.data()["owner_setup"] != "existing_account" {
		t.Fatalf("expected existing_account: %v", r.data())
	}
	expectErr(t, do(t, "POST", "/platform/tenants", map[string]any{"name": "Dup", "code": code, "owner": map[string]any{"email": "owner@airtel.test"}}, bearer(pa.Access)), 409, "TENANT_CODE_TAKEN")
	s := login(t, "owner@airtel.test", demoPassword, code)
	expect(t, do(t, "GET", "/audit-logs", nil, bearer(s.Access)), 200)
}
