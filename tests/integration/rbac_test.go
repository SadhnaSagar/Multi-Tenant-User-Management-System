//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestRBAC_PermissionChangesApplyImmediately(t *testing.T) {
	code, owner := newTenant(t)
	r := do(t, "POST", "/roles", map[string]any{"name": "Reader", "permissions": []string{"user:read"}}, bearer(owner.Access))
	expect(t, r, 201)
	roleID := str(r.data()["id"])
	email := uniq("reader") + "@example.test"
	expect(t, do(t, "POST", "/users", map[string]any{"email": email, "full_name": "Reader", "password": demoPassword, "role_ids": []string{roleID}}, bearer(owner.Access)), 201)
	u := login(t, email, demoPassword, code)

	expect(t, do(t, "GET", "/users", nil, bearer(u.Access)), 200) // warms the permission cache
	expect(t, do(t, "PUT", "/roles/"+roleID+"/permissions", map[string]any{"permissions": []string{}}, bearer(owner.Access)), 200)
	expectErr(t, do(t, "GET", "/users", nil, bearer(u.Access)), 403, "FORBIDDEN") // same token, cache invalidated
	expect(t, do(t, "PUT", "/roles/"+roleID+"/permissions", map[string]any{"permissions": []string{"user:read"}}, bearer(owner.Access)), 200)
	expect(t, do(t, "GET", "/users", nil, bearer(u.Access)), 200)
}

func TestRBAC_MultipleRolesUnionPermissions(t *testing.T) {
	code, owner := newTenant(t)
	r1 := do(t, "POST", "/roles", map[string]any{"name": "R1", "permissions": []string{"user:read"}}, bearer(owner.Access))
	r2 := do(t, "POST", "/roles", map[string]any{"name": "R2", "permissions": []string{"audit:read"}}, bearer(owner.Access))
	u, _ := createUser(t, owner, code)
	expect(t, do(t, "PUT", "/users/"+u.UserID+"/roles", map[string]any{"role_ids": []string{str(r1.data()["id"]), str(r2.data()["id"])}}, bearer(owner.Access)), 200)
	expect(t, do(t, "GET", "/users", nil, bearer(u.Access)), 200)
	expect(t, do(t, "GET", "/audit-logs", nil, bearer(u.Access)), 200)
	expectErr(t, do(t, "GET", "/roles", nil, bearer(u.Access)), 403, "FORBIDDEN")
}

func TestRBAC_PrivilegeEscalationBlocked(t *testing.T) {
	code, owner := newTenant(t)
	// A "role manager" who may edit roles but does not hold audit:read.
	mgr, _ := createUser(t, owner, code, "role:create", "role:read", "role:update", "role:assign", "user:read", "apikey:create")

	expectErr(t, do(t, "POST", "/roles", map[string]any{"name": "Escalate", "permissions": []string{"audit:read"}}, bearer(mgr.Access)), 403, "PRIVILEGE_ESCALATION")
	ok := do(t, "POST", "/roles", map[string]any{"name": "Fine", "permissions": []string{"user:read"}}, bearer(mgr.Access))
	expect(t, ok, 201)
	expectErr(t, do(t, "PUT", "/roles/"+str(ok.data()["id"])+"/permissions", map[string]any{"permissions": []string{"user:read", "user:delete"}}, bearer(mgr.Access)), 403, "PRIVILEGE_ESCALATION")

	// Cannot hand itself the Owner role either.
	roles := do(t, "GET", "/roles", nil, bearer(owner.Access)).list()
	var ownerRole string
	for _, r := range roles {
		if r.(map[string]any)["is_owner"] == true {
			ownerRole = str(r.(map[string]any)["id"])
		}
	}
	expectErr(t, do(t, "POST", "/users/"+mgr.UserID+"/roles/"+ownerRole, nil, bearer(mgr.Access)), 403, "PRIVILEGE_ESCALATION")
	// Nor create an API key with more power than it has.
	expectErr(t, do(t, "POST", "/api-keys", map[string]any{"name": "key", "permissions": []string{"audit:read"}}, bearer(mgr.Access)), 403, "PRIVILEGE_ESCALATION")
}

func TestRBAC_OwnerRoleAndLastOwnerProtection(t *testing.T) {
	code, owner := newTenant(t)
	var ownerRole string
	for _, r := range do(t, "GET", "/roles", nil, bearer(owner.Access)).list() {
		if r.(map[string]any)["is_owner"] == true {
			ownerRole = str(r.(map[string]any)["id"])
		}
	}
	expectErr(t, do(t, "DELETE", "/roles/"+ownerRole, nil, bearer(owner.Access)), 409, "OWNER_ROLE_PROTECTED")
	expectErr(t, do(t, "PUT", "/roles/"+ownerRole+"/permissions", map[string]any{"permissions": []string{}}, bearer(owner.Access)), 409, "OWNER_ROLE_PROTECTED")
	expect(t, do(t, "PATCH", "/roles/"+ownerRole, map[string]any{"name": "Founders"}, bearer(owner.Access)), 200) // rename is allowed

	// The only owner cannot lose the role.
	expectErr(t, do(t, "DELETE", "/users/"+owner.UserID+"/roles/"+ownerRole, nil, bearer(owner.Access)), 409, "LAST_OWNER")

	// With a second owner it works.
	second, _ := createUser(t, owner, code)
	expect(t, do(t, "POST", "/users/"+second.UserID+"/roles/"+ownerRole, nil, bearer(owner.Access)), 200)
	expect(t, do(t, "DELETE", "/users/"+owner.UserID+"/roles/"+ownerRole, nil, bearer(second.Access)), 200)
	expectErr(t, do(t, "DELETE", "/users/"+second.UserID, nil, bearer(second.Access)), 409, "CONFLICT") // cannot remove yourself
}

func TestRoles_CRUD_Clone_Matrix(t *testing.T) {
	_, owner := newTenant(t)
	B := bearer(owner.Access)
	c := do(t, "POST", "/roles", map[string]any{"name": "Support", "description": "help desk", "permissions": []string{"user:read", "user:update"}}, B)
	expect(t, c, 201)
	id := str(c.data()["id"])
	expectErr(t, do(t, "POST", "/roles", map[string]any{"name": "support"}, B), 409, "ROLE_NAME_TAKEN")
	expectErr(t, do(t, "POST", "/roles", map[string]any{"name": "Bad", "permissions": []string{"nuke:everything"}}, B), 400, "VALIDATION_ERROR")

	cl := do(t, "POST", "/roles/"+id+"/clone", map[string]any{"name": "Support L2"}, B)
	expect(t, cl, 201)
	if len(cl.data()["permissions"].([]any)) != 2 {
		t.Fatalf("clone lost permissions: %v", cl.data())
	}
	m := do(t, "GET", "/roles/matrix", nil, B)
	expect(t, m, 200)
	if len(m.data()["resources"].([]any)) < 5 || len(m.data()["roles"].([]any)) != 3 {
		t.Fatalf("unexpected matrix: %v", m.data())
	}
	expect(t, do(t, "DELETE", "/roles/"+id, nil, B), 204)
	expectErr(t, do(t, "GET", "/roles/"+id, nil, B), 404, "NOT_FOUND")

	perms := do(t, "GET", "/permissions", nil, B).list()
	if len(perms) != 21 {
		t.Fatalf("expected 21 permissions, got %d", len(perms))
	}
}

func TestAuthzCheckAndMyPermissions(t *testing.T) {
	mgr := login(t, "manager@neosofttech.test", demoPassword, "neosofttech")
	r := do(t, "POST", "/authz/check", map[string]any{"permissions": []string{"user:create", "user:delete"}}, bearer(mgr.Access))
	expect(t, r, 200)
	res := r.data()["results"].(map[string]any)
	if res["user:create"] != true || res["user:delete"] != false || r.data()["allowed"] != false {
		t.Fatalf("unexpected check result: %v", r.data())
	}
	p := do(t, "GET", "/me/permissions", nil, bearer(mgr.Access))
	expect(t, p, 200)
	if !strings.Contains(string(p.Raw), "user:update") {
		t.Fatalf("missing user:update: %s", p.Raw)
	}
}
