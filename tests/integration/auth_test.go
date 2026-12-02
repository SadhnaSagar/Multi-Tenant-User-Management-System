//go:build integration

package integration

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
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

func TestLockout_AfterRepeatedFailures(t *testing.T) {
	code, owner := newTenant(t)
	_, email := createUser(t, owner, code)
	for i := 0; i < 4; i++ {
		expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": email, "password": "wrong", "tenant_code": code}), 401, "INVALID_CREDENTIALS")
	}
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": email, "password": "wrong", "tenant_code": code}), 423, "ACCOUNT_LOCKED")
	// Even the right password is refused while locked.
	expectErr(t, do(t, "POST", "/auth/login", map[string]any{"email": email, "password": demoPassword, "tenant_code": code}), 423, "ACCOUNT_LOCKED")
	if _, ok := mail.Last(email); !ok {
		t.Fatal("expected a lockout notification e-mail")
	}
	// Platform admin unlocks.
	pa := platformAdmin(t)
	users := do(t, "GET", "/platform/users?search="+email, nil, bearer(pa.Access)).list()
	id := str(users[0].(map[string]any)["id"])
	expect(t, do(t, "POST", "/platform/users/"+id+"/unlock", nil, bearer(pa.Access)), 204)
	login(t, email, demoPassword, code)
}

func TestMFA_EnrolLoginAndBackupCode(t *testing.T) {
	code, owner := newTenant(t)
	u, email := createUser(t, owner, code)

	setup := do(t, "POST", "/me/mfa/setup", nil, bearer(u.Access))
	expect(t, setup, 200)
	secret := str(setup.data()["secret"])
	expectErr(t, do(t, "POST", "/me/mfa/enable", map[string]any{"code": "000000"}, bearer(u.Access)), 400, "VALIDATION_ERROR")
	c, _ := totp.GenerateCode(secret, time.Now())
	en := do(t, "POST", "/me/mfa/enable", map[string]any{"code": c}, bearer(u.Access))
	expect(t, en, 200)
	backups := en.data()["backup_codes"].([]any)
	if len(backups) != 10 {
		t.Fatalf("expected 10 backup codes, got %d", len(backups))
	}

	// Password alone now yields an MFA challenge, not tokens.
	r := do(t, "POST", "/auth/login", map[string]any{"email": email, "password": demoPassword, "tenant_code": code})
	expect(t, r, 200)
	if r.data()["mfa_required"] != true || r.data()["access_token"] != nil {
		t.Fatalf("expected MFA challenge: %v", r.data())
	}
	mfaTok := str(r.data()["mfa_token"])
	expectErr(t, do(t, "POST", "/auth/login/mfa", map[string]any{"mfa_token": mfaTok, "code": "123456"}), 401, "INVALID_MFA_CODE")

	// Backup code works exactly once.
	bc := str(backups[0])
	ok := do(t, "POST", "/auth/login/mfa", map[string]any{"mfa_token": mfaTok, "code": bc})
	expect(t, ok, 200)
	sessionFrom(t, ok.data())
	expectErr(t, do(t, "POST", "/auth/login/mfa", map[string]any{"mfa_token": mfaTok, "code": bc}), 401, "INVALID_MFA_CODE")

	// The same TOTP code cannot be replayed.
	c2, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	expect(t, do(t, "POST", "/auth/login/mfa", map[string]any{"mfa_token": mfaTok, "code": c2}), 200)
	expectErr(t, do(t, "POST", "/auth/login/mfa", map[string]any{"mfa_token": mfaTok, "code": c2}), 401, "INVALID_MFA_CODE")
}

func TestTenantRequiresMFA_ForcesEnrolment(t *testing.T) {
	code, owner := newTenant(t)
	u, email := createUser(t, owner, code, "user:read")
	expect(t, do(t, "PATCH", "/tenant", map[string]any{"require_mfa": true}, bearer(owner.Access)), 200)

	s := login(t, email, demoPassword, code)
	expectErr(t, do(t, "GET", "/users", nil, bearer(s.Access)), 403, "MFA_SETUP_REQUIRED")
	expect(t, do(t, "GET", "/me", nil, bearer(s.Access)), 200)
	setup := do(t, "POST", "/me/mfa/setup", nil, bearer(s.Access))
	expect(t, setup, 200)
	c, _ := totp.GenerateCode(str(setup.data()["secret"]), time.Now())
	expect(t, do(t, "POST", "/me/mfa/enable", map[string]any{"code": c}, bearer(s.Access)), 200)
	// After refresh the restriction is lifted.
	r := do(t, "POST", "/auth/refresh", map[string]any{"refresh_token": s.Refresh})
	expect(t, r, 200)
	expect(t, do(t, "GET", "/users", nil, bearer(sessionFrom(t, r.data()).Access)), 200)
	_ = u
}

func TestPasswordReset_Flow(t *testing.T) {
	code, owner := newTenant(t)
	u, email := createUser(t, owner, code)

	expect(t, do(t, "POST", "/auth/password/forgot", map[string]any{"email": "nobody@example.test"}), 202)
	expect(t, do(t, "POST", "/auth/password/forgot", map[string]any{"email": email}), 202)
	tok := tokenFromMail(t, email)
	expectErr(t, do(t, "POST", "/auth/password/reset", map[string]any{"token": tok, "new_password": "weak"}), 400, "WEAK_PASSWORD")
	expect(t, do(t, "POST", "/auth/password/reset", map[string]any{"token": tok, "new_password": "Brand-N3w-Pass"}), 200)
	expectErr(t, do(t, "POST", "/auth/password/reset", map[string]any{"token": tok, "new_password": "Brand-N3w-Pass2"}), 400, "VALIDATION_ERROR")
	// Old sessions were signed out; new password works.
	expectErr(t, do(t, "GET", "/me", nil, bearer(u.Access)), 401, "SESSION_REVOKED")
	login(t, email, "Brand-N3w-Pass", code)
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

func TestSessions_ListRevokeAndForceLogout(t *testing.T) {
	code, owner := newTenant(t)
	a, email := createUser(t, owner, code)
	b := login(t, email, demoPassword, code)
	list := do(t, "GET", "/me/sessions", nil, bearer(a.Access)).list()
	if len(list) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(list))
	}
	var other string
	for _, s := range list {
		if s.(map[string]any)["current"] != true {
			other = str(s.(map[string]any)["id"])
		}
	}
	expect(t, do(t, "DELETE", "/me/sessions/"+other, nil, bearer(a.Access)), 204)
	expectErr(t, do(t, "GET", "/me", nil, bearer(b.Access)), 401, "SESSION_REVOKED")

	// Admin force-logout.
	expect(t, do(t, "DELETE", "/users/"+a.UserID+"/sessions", nil, bearer(owner.Access)), 200)
	expectErr(t, do(t, "GET", "/me", nil, bearer(a.Access)), 401, "SESSION_REVOKED")
}
