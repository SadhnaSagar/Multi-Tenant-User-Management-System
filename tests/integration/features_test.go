//go:build integration

package integration

import (
	"encoding/csv"
	"strings"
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
	expectErr(t, do(t, "POST", "/users", map[string]any{"email": "manager@neosofttech.test", "full_name": "Dup", "password": demoPassword}, B), 409, "EMAIL_TAKEN")

	// Disable → filtered, cannot log in to this tenant.
	u := r.list()[0].(map[string]any)
	id := str(u["id"])
	expect(t, do(t, "PATCH", "/users/"+id, map[string]any{"status": "disabled"}, B), 200)
	dis := do(t, "GET", "/users?status=disabled", nil, B).list()
	if len(dis) != 1 || str(dis[0].(map[string]any)["id"]) != id {
		t.Fatalf("status filter failed: %v", dis)
	}
}

func TestOptimisticLocking_ETag(t *testing.T) {
	code, owner := newTenant(t)
	u, _ := createUser(t, owner, code)
	B := bearer(owner.Access)
	g := do(t, "GET", "/users/"+u.UserID, nil, B)
	expect(t, g, 200)
	etag := g.Headers.Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	expect(t, do(t, "PATCH", "/users/"+u.UserID, map[string]any{"full_name": "First Writer"}, B, withHeader("If-Match", etag)), 200)
	expectErr(t, do(t, "PATCH", "/users/"+u.UserID, map[string]any{"full_name": "Second Writer"}, B, withHeader("If-Match", etag)), 412, "VERSION_MISMATCH")
}

func TestIdempotencyKey(t *testing.T) {
	_, owner := newTenant(t)
	B := bearer(owner.Access)
	key := withHeader("Idempotency-Key", uniq("idem"))
	body := map[string]any{"email": uniq("idem") + "@example.test", "full_name": "Idem", "password": demoPassword}
	first := do(t, "POST", "/users", body, B, key)
	expect(t, first, 201)
	second := do(t, "POST", "/users", body, B, key)
	expect(t, second, 201)
	if second.Headers.Get("Idempotent-Replayed") != "true" || str(second.data()["id"]) != str(first.data()["id"]) {
		t.Fatalf("retry was not replayed: %s", second.Raw)
	}
	body["full_name"] = "Different"
	expectErr(t, do(t, "POST", "/users", body, B, key), 400, "IDEMPOTENCY_KEY_REUSED")
}

func TestInvitation_NewAndExistingAccounts(t *testing.T) {
	code, owner := newTenant(t)
	B := bearer(owner.Access)
	var managerRole string
	r := do(t, "POST", "/roles", map[string]any{"name": "Manager", "permissions": []string{"user:read", "user:create"}}, B)
	expect(t, r, 201)
	managerRole = str(r.data()["id"])

	// 1) brand-new person
	email := uniq("new") + "@example.test"
	inv := do(t, "POST", "/invitations", map[string]any{"email": email, "full_name": "New Hire", "role_ids": []string{managerRole}}, B)
	expect(t, inv, 201)
	if inv.data()["email_sent"] != true {
		t.Fatalf("invitation e-mail not sent: %v", inv.data())
	}
	expectErr(t, do(t, "POST", "/invitations", map[string]any{"email": email}, B), 409, "INVITATION_EXISTS")
	tok := tokenFromMail(t, email)
	pv := do(t, "GET", "/auth/invitations/"+tok, nil)
	expect(t, pv, 200)
	if pv.data()["account_exists"] != false || pv.data()["tenant_code"] != code {
		t.Fatalf("unexpected preview %v", pv.data())
	}
	expectErr(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok, "password": "weak"}), 400, "WEAK_PASSWORD")
	expect(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok, "password": "Welc0me-Aboard"}), 200)
	expectErr(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok, "password": "Welc0me-Aboard"}), 400, "VALIDATION_ERROR")
	nu := login(t, email, "Welc0me-Aboard", code)
	me := do(t, "GET", "/me", nil, bearer(nu.Access)).data()
	if len(me["roles"].([]any)) != 1 {
		t.Fatalf("invited roles not applied: %v", me["roles"])
	}

	// 2) person who already has an account elsewhere (no password needed)
	inv2 := do(t, "POST", "/invitations", map[string]any{"email": "manager@airtel.test"}, B)
	expect(t, inv2, 201)
	tok2 := tokenFromMail(t, "manager@airtel.test")
	expect(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok2}), 200)
	login(t, "manager@airtel.test", demoPassword, code)
	expectErr(t, do(t, "POST", "/invitations", map[string]any{"email": "manager@airtel.test"}, B), 409, "ALREADY_MEMBER")

	// 3) revoked invitations cannot be used
	email3 := uniq("rev") + "@example.test"
	inv3 := do(t, "POST", "/invitations", map[string]any{"email": email3}, B)
	tok3 := tokenFromMail(t, email3)
	expect(t, do(t, "DELETE", "/invitations/"+str(inv3.data()["id"]), nil, B), 204)
	expectErr(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok3, "full_name": "X", "password": "Welc0me-Aboard"}), 400, "VALIDATION_ERROR")
}

func TestPlatform_CreateTenantWithInvitedOwner(t *testing.T) {
	pa := platformAdmin(t)
	code := uniq("inv")
	email := code + "@example.test"
	r := do(t, "POST", "/platform/tenants", map[string]any{"name": "Invited Co", "code": code, "owner": map[string]any{"email": email}}, bearer(pa.Access))
	expect(t, r, 201)
	if r.data()["owner_setup"] != "invited" {
		t.Fatalf("expected invited owner: %v", r.data())
	}
	expectErr(t, do(t, "POST", "/platform/tenants", map[string]any{"name": "Dup", "code": code, "owner": map[string]any{"email": email}}, bearer(pa.Access)), 409, "TENANT_CODE_TAKEN")
	tok := tokenFromMail(t, email)
	expect(t, do(t, "POST", "/auth/invitations/accept", map[string]any{"token": tok, "full_name": "Founder", "password": "F0under-Pass"}), 200)
	s := login(t, email, "F0under-Pass", code)
	// The invited owner holds every permission.
	expect(t, do(t, "GET", "/audit-logs", nil, bearer(s.Access)), 200)
}

func TestCSV_ImportAndExport(t *testing.T) {
	_, owner := newTenant(t)
	B := bearer(owner.Access)
	expect(t, do(t, "POST", "/roles", map[string]any{"name": "Sales", "permissions": []string{"user:read"}}, B), 201)
	a, b := uniq("csv")+"@example.test", uniq("csv")+"@example.test"
	csvBody := "email,full_name,roles\n" +
		a + ",Alice,Sales\n" +
		b + ",Bob,\n" +
		"not-an-email,Bad,\n" +
		a + ",Alice again,\n" +
		uniq("csv") + "@example.test,Carol,Unknown Role\n"
	r := upload(t, "/users/import", "file", "users.csv", []byte(csvBody), B)
	expect(t, r, 200)
	d := r.data()
	if d["total"].(float64) != 5 || d["invited"].(float64) != 2 || d["skipped"].(float64) != 1 || d["failed"].(float64) != 2 {
		t.Fatalf("unexpected import report: %v", d)
	}

	exp := do(t, "GET", "/users/export", nil, B)
	expect(t, exp, 200)
	rows, err := csv.NewReader(strings.NewReader(string(exp.Raw))).ReadAll()
	if err != nil || len(rows) < 2 || rows[0][1] != "email" {
		t.Fatalf("bad CSV export: %v %q", err, exp.Raw)
	}
	al := do(t, "GET", "/audit-logs/export", nil, B)
	expect(t, al, 200)
	if !strings.Contains(string(al.Raw), "invitation.bulk_import") {
		t.Fatal("audit export missing bulk import entry")
	}
}

func TestAPIKeys_ScopedPermissionsAndRevocation(t *testing.T) {
	_, owner := newTenant(t)
	B := bearer(owner.Access)
	k := do(t, "POST", "/api-keys", map[string]any{"name": "CRM", "permissions": []string{"user:read"}, "expires_in_days": 30}, B)
	expect(t, k, 201)
	key, id := str(k.data()["api_key"]), str(k.data()["id"])
	expect(t, do(t, "GET", "/users", nil, apiKey(key)), 200)
	expect(t, do(t, "GET", "/users", nil, withHeader("Authorization", "ApiKey "+key)), 200)
	expectErr(t, do(t, "POST", "/roles", map[string]any{"name": "x"}, apiKey(key)), 403, "FORBIDDEN")
	expectErr(t, do(t, "GET", "/me", nil, apiKey(key)), 403, "FORBIDDEN")       // users only
	expectErr(t, do(t, "GET", "/api-keys", nil, apiKey(key)), 403, "FORBIDDEN") // keys cannot manage keys
	list := do(t, "GET", "/api-keys", nil, B).list()
	if strings.Contains(string(do(t, "GET", "/api-keys", nil, B).Raw), key) || len(list) != 1 {
		t.Fatal("API key secret must never be returned after creation")
	}
	expect(t, do(t, "DELETE", "/api-keys/"+id, nil, B), 204)
	expectErr(t, do(t, "GET", "/users", nil, apiKey(key)), 401, "UNAUTHORIZED")
	expectErr(t, do(t, "GET", "/users", nil, apiKey("umk_nope_nope")), 401, "UNAUTHORIZED")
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

func TestTenantSettingsAndStats(t *testing.T) {
	code, owner := newTenant(t)
	B := bearer(owner.Access)
	g := do(t, "GET", "/tenant", nil, B)
	expect(t, g, 200)
	expect(t, do(t, "PATCH", "/tenant", map[string]any{"password_min_length": 14, "password_require_symbol": true}, B, withHeader("If-Match", g.Headers.Get("ETag"))), 200)
	expectErr(t, do(t, "PATCH", "/tenant", map[string]any{"name": "Again"}, B, withHeader("If-Match", g.Headers.Get("ETag"))), 412, "VERSION_MISMATCH")
	// The new policy applies to new passwords in this tenant.
	expectErr(t, do(t, "POST", "/users", map[string]any{"email": uniq("p") + "@example.test", "full_name": "P", "password": "Passw0rd1234"}, B), 400, "WEAK_PASSWORD")
	expect(t, do(t, "POST", "/users", map[string]any{"email": uniq("p") + "@example.test", "full_name": "P", "password": "Passw0rd!12345"}, B), 201)

	s := do(t, "GET", "/tenant/stats", nil, B)
	expect(t, s, 200)
	users := s.data()["users"].(map[string]any)
	if users["total"].(float64) != 2 || len(s.data()["logins_last_30_days"].([]any)) == 0 {
		t.Fatalf("unexpected stats: %v", s.data())
	}
	_ = code
}

func TestHealthAndDocs(t *testing.T) {
	for _, p := range []string{"/healthz", "/readyz", "/metrics", "/swagger/doc.json"} {
		res, err := httpGet(server.URL + p)
		if err != nil || res != 200 {
			t.Fatalf("%s: %v %d", p, err, res)
		}
	}
}
