//go:build integration

package integration

import (
	"testing"
)

// Cross-tenant access must be indistinguishable from "does not exist" (404),
// for every resource type, for reads AND writes. The tenant always comes from
// the token; there is no way to address another tenant's data.
func TestTenantIsolation_CrossTenantAccessIs404(t *testing.T) {
	codeA, ownerA := newTenant(t)
	codeB, ownerB := newTenant(t)
	userA, _ := createUser(t, ownerA, codeA, "user:read")

	roleA := do(t, "POST", "/roles", map[string]any{"name": "A-only", "permissions": []string{"user:read"}}, bearer(ownerA.Access))
	expect(t, roleA, 201)
	roleAID := str(roleA.data()["id"])
	inv := do(t, "POST", "/invitations", map[string]any{"email": uniq("inv") + "@example.test"}, bearer(ownerA.Access))
	expect(t, inv, 201)
	invAID := str(inv.data()["id"])
	key := do(t, "POST", "/api-keys", map[string]any{"name": "A key", "permissions": []string{"user:read"}}, bearer(ownerA.Access))
	expect(t, key, 201)
	keyAID := str(key.data()["id"])

	B := bearer(ownerB.Access) // B is an Owner: it holds every permission in its own tenant
	cases := []struct {
		method, path string
		body         any
	}{
		{"GET", "/users/" + userA.UserID, nil},
		{"PATCH", "/users/" + userA.UserID, map[string]any{"full_name": "hacked"}},
		{"DELETE", "/users/" + userA.UserID, nil},
		{"GET", "/users/" + userA.UserID + "/roles", nil},
		{"PUT", "/users/" + userA.UserID + "/roles", map[string]any{"role_ids": []string{}}},
		{"GET", "/users/" + userA.UserID + "/sessions", nil},
		{"DELETE", "/users/" + userA.UserID + "/sessions", nil},
		{"GET", "/roles/" + roleAID, nil},
		{"PATCH", "/roles/" + roleAID, map[string]any{"name": "hacked"}},
		{"PUT", "/roles/" + roleAID + "/permissions", map[string]any{"permissions": []string{}}},
		{"POST", "/roles/" + roleAID + "/clone", map[string]any{"name": "stolen"}},
		{"DELETE", "/roles/" + roleAID, nil},
		{"DELETE", "/invitations/" + invAID, nil},
		{"POST", "/invitations/" + invAID + "/resend", nil},
		{"DELETE", "/api-keys/" + keyAID, nil},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			expectErr(t, do(t, c.method, c.path, c.body, B), 404, "NOT_FOUND")
		})
	}

	// Assigning tenant A's role to a tenant B user is rejected, not executed.
	userB, _ := createUser(t, ownerB, codeB, "user:read")
	bID := userB.UserID
	expectErr(t, do(t, "POST", "/users/"+bID+"/roles/"+roleAID, nil, B), 400, "VALIDATION_ERROR")

	// Nothing leaked into B's lists.
	for _, u := range do(t, "GET", "/users?limit=100", nil, B).list() {
		if str(u.(map[string]any)["id"]) == userA.UserID {
			t.Fatal("tenant A user visible in tenant B list")
		}
	}
	for _, r := range do(t, "GET", "/roles?limit=100", nil, B).list() {
		if str(r.(map[string]any)["id"]) == roleAID {
			t.Fatal("tenant A role visible in tenant B list")
		}
	}
	// A's data is intact.
	expect(t, do(t, "GET", "/roles/"+roleAID, nil, bearer(ownerA.Access)), 200)
	expect(t, do(t, "GET", "/users/"+userA.UserID, nil, bearer(ownerA.Access)), 200)
}

func TestTenantIsolation_AuditLogsAreScoped(t *testing.T) {
	_, ownerA := newTenant(t)
	_, ownerB := newTenant(t)
	expect(t, do(t, "POST", "/roles", map[string]any{"name": "Secret-A-Role", "permissions": []string{}}, bearer(ownerA.Access)), 201)
	logs := do(t, "GET", "/audit-logs?limit=200", nil, bearer(ownerB.Access)).list()
	for _, l := range logs {
		if str(l.(map[string]any)["tenant_id"]) == ownerA.TenantID {
			t.Fatal("tenant B can read tenant A audit entries")
		}
	}
	// tenant_id query param cannot widen the scope.
	r := do(t, "GET", "/audit-logs?tenant_id="+ownerA.TenantID, nil, bearer(ownerB.Access))
	expect(t, r, 200)
	for _, l := range r.list() {
		if str(l.(map[string]any)["tenant_id"]) == ownerA.TenantID {
			t.Fatal("tenant_id filter leaked another tenant's audit entries")
		}
	}
}

func TestTenantIsolation_APIKeyIsBoundToItsTenant(t *testing.T) {
	_, ownerA := newTenant(t)
	codeB, ownerB := newTenant(t)
	userB, _ := createUser(t, ownerB, codeB, "user:read")
	k := do(t, "POST", "/api-keys", map[string]any{"name": "A reader", "permissions": []string{"user:read"}}, bearer(ownerA.Access))
	expect(t, k, 201)
	key := str(k.data()["api_key"])
	expectErr(t, do(t, "GET", "/users/"+userB.UserID, nil, apiKey(key)), 404, "NOT_FOUND")
}

func TestTenantSuspension_BlocksEverythingImmediately(t *testing.T) {
	code, owner := newTenant(t)
	k := do(t, "POST", "/api-keys", map[string]any{"name": "key", "permissions": []string{"user:read"}}, bearer(owner.Access))
	expect(t, k, 201)
	key := str(k.data()["api_key"])
	expect(t, do(t, "GET", "/users", nil, apiKey(key)), 200)

	pa := platformAdmin(t)
	expect(t, do(t, "PUT", "/platform/tenants/"+owner.TenantID+"/status", map[string]any{"status": "suspended"}, bearer(pa.Access)), 200)
	expectErr(t, do(t, "GET", "/users", nil, bearer(owner.Access)), 401, "SESSION_REVOKED")
	expectErr(t, do(t, "GET", "/users", nil, apiKey(key)), 401, "TENANT_SUSPENDED")
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": code + "-owner@example.test", "password": demoPassword, "tenant_code": code}), 401, "TENANT_SUSPENDED")

	expect(t, do(t, "PUT", "/platform/tenants/"+owner.TenantID+"/status", map[string]any{"status": "active"}, bearer(pa.Access)), 200)
	expect(t, do(t, "GET", "/users", nil, apiKey(key)), 200)
}

func TestRemovedMember_LosesAccessImmediately(t *testing.T) {
	code, owner := newTenant(t)
	u, _ := createUser(t, owner, code, "user:read")
	expect(t, do(t, "GET", "/users", nil, bearer(u.Access)), 200)
	expect(t, do(t, "DELETE", "/users/"+u.UserID, nil, bearer(owner.Access)), 204)
	r := do(t, "GET", "/users", nil, bearer(u.Access))
	if r.Status != 401 {
		t.Fatalf("removed member still has access: %d", r.Status)
	}
	expectErr(t, do(t, "GET", "/users/"+u.UserID, nil, bearer(owner.Access)), 404, "NOT_FOUND")
}
