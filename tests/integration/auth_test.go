//go:build integration

package integration

import (
	"testing"
)

func TestLogin_SuccessAndMe(t *testing.T) {
	s := login(t, "manager@neosofttech.test", demoPassword, "neosofttech")
	r := do(t, "GET", "/me", nil, bearer(s.Access))
	expect(t, r, 200)
	d := r.data()
	if d["scope"] != "tenant" || d["tenant"].(map[string]any)["code"] != "neosofttech" {
		t.Fatalf("unexpected /me: %v", d)
	}
	perms := d["permissions"].([]any)
	for _, p := range perms {
		if p == "user:delete" {
			t.Fatal("manager must not hold user:delete")
		}
	}
}

func TestLogin_Failures(t *testing.T) {
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "manager@neosofttech.test", "password": "nope", "tenant_code": "neosofttech"}), 401, "INVALID_CREDENTIALS")
	// Unknown e-mail and wrong tenant give the SAME answer (no enumeration).
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "ghost@neosofttech.test", "password": demoPassword, "tenant_code": "neosofttech"}), 401, "INVALID_CREDENTIALS")
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "manager@neosofttech.test", "password": demoPassword, "tenant_code": "airtel"}), 401, "INVALID_CREDENTIALS")
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "manager@neosofttech.test", "password": demoPassword}), 400, "VALIDATION_ERROR")
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "not-an-email", "password": "x"}), 400, "VALIDATION_ERROR")
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": "a@b.test", "password": "x", "unexpected": 1}), 400, "BAD_REQUEST")
}

func TestPlatformAdmin_LoginWithoutTenant(t *testing.T) {
	pa := platformAdmin(t)
	expect(t, do(t, "GET", "/platform/tenants", nil, bearer(pa.Access)), 200)
	// A platform token is not an organization token.
	expectErr(t, do(t, "GET", "/users", nil, bearer(pa.Access)), 403, "FORBIDDEN")
	// A tenant token cannot reach platform endpoints.
	s := login(t, "owner@neosofttech.test", demoPassword, "neosofttech")
	expectErr(t, do(t, "GET", "/platform/tenants", nil, bearer(s.Access)), 403, "FORBIDDEN")
}

func Test401vs403(t *testing.T) {
	expectErr(t, do(t, "GET", "/users", nil), 401, "UNAUTHORIZED")
	expectErr(t, do(t, "GET", "/users", nil, bearer("garbage")), 401, "UNAUTHORIZED")
	mgr := login(t, "manager@neosofttech.test", demoPassword, "neosofttech")
	expect(t, do(t, "GET", "/users", nil, bearer(mgr.Access)), 200)
	r := do(t, "GET", "/audit-logs", nil, bearer(mgr.Access))
	expectErr(t, r, 403, "FORBIDDEN")
	missing := r.Body["error"].(map[string]any)["details"].(map[string]any)["missing_permissions"].([]any)
	if len(missing) != 1 || missing[0] != "audit:read" {
		t.Fatalf("missing_permissions = %v", missing)
	}
}

func TestRefresh_RotationAndReuseDetection(t *testing.T) {
	s := login(t, "admin@neosofttech.test", demoPassword, "neosofttech")
	r1 := do(t, "POST", "/auth/refresh", map[string]any{"refresh_token": s.Refresh})
	expect(t, r1, 200)
	s2 := sessionFrom(t, r1.data())
	if s2.Refresh == s.Refresh {
		t.Fatal("refresh token was not rotated")
	}
	expect(t, do(t, "GET", "/me", nil, bearer(s2.Access)), 200)

	// Replaying the consumed token = theft signal: whole session revoked.
	expectErr(t, do(t, "POST", "/auth/refresh", map[string]any{"refresh_token": s.Refresh}), 401, "SESSION_REVOKED")
	expectErr(t, do(t, "GET", "/me", nil, bearer(s2.Access)), 401, "SESSION_REVOKED")
	expectErr(t, do(t, "POST", "/auth/refresh", map[string]any{"refresh_token": s2.Refresh}), 401, "UNAUTHORIZED")
}

func TestLogout_RevokesAccessTokenImmediately(t *testing.T) {
	s := login(t, "admin@neosofttech.test", demoPassword, "neosofttech")
	expect(t, do(t, "POST", "/auth/logout", nil, bearer(s.Access)), 204)
	expectErr(t, do(t, "GET", "/me", nil, bearer(s.Access)), 401, "SESSION_REVOKED")
}

func TestSwitchTenant_MultiTenantUser(t *testing.T) {
	s := login(t, "ravi@example.test", demoPassword, "neosofttech")
	me := do(t, "GET", "/me", nil, bearer(s.Access)).data()
	if len(me["memberships"].([]any)) != 2 {
		t.Fatalf("ravi should belong to 2 tenants: %v", me["memberships"])
	}
	// Admin in neosofttech (can delete), Manager in airtel (cannot).
	r := do(t, "POST", "/auth/switch-tenant", map[string]any{"tenant_code": "airtel"}, bearer(s.Access))
	expect(t, r, 200)
	g := sessionFrom(t, r.data())
	mg := do(t, "GET", "/me", nil, bearer(g.Access)).data()
	if mg["tenant"].(map[string]any)["code"] != "airtel" {
		t.Fatalf("expected airtel, got %v", mg["tenant"])
	}
	expectErr(t, do(t, "GET", "/me", nil, bearer(s.Access)), 401, "SESSION_REVOKED") // old session revoked
	expectErr(t, do(t, "POST", "/auth/switch-tenant", map[string]any{"tenant_code": "does-not-exist"}, bearer(g.Access)), 404, "NOT_FOUND")
}

func TestChangePassword_SignsOutOtherSessions(t *testing.T) {
	code, owner := newTenant(t)
	a, email := createUser(t, owner, code)
	b := login(t, email, demoPassword, code)
	expectErr(t, do(t, "PUT", "/me/password", map[string]any{"current_password": "wrong", "new_password": "An0ther-Pass"}, bearer(a.Access)), 401, "INVALID_CREDENTIALS")
	expect(t, do(t, "PUT", "/me/password", map[string]any{"current_password": demoPassword, "new_password": "An0ther-Pass"}, bearer(a.Access)), 204)
	expect(t, do(t, "GET", "/me", nil, bearer(a.Access)), 200)
	expectErr(t, do(t, "GET", "/me", nil, bearer(b.Access)), 401, "SESSION_REVOKED")
}
