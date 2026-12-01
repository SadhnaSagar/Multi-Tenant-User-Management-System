package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
)

var (
	secretA = []byte("first-secret-key-0123456789abcdef-xyz")
	secretB = []byte("second-secret-key-0123456789abcdef-xyz")
)

func newTM(secret, prev []byte) *TokenManager {
	return NewTokenManager(secret, prev, "iss", "aud", 15*time.Minute, 5*time.Minute)
}

func TestAccessToken_RoundTrip(t *testing.T) {
	tm := newTM(secretA, nil)
	in := AccessTokenInput{UserID: uuid.New(), Email: "a@b.test", TenantID: uuid.New(), SessionID: uuid.New(), Scope: authz.ScopeTenant}
	tok, exp, err := tm.IssueAccess(in)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(exp) > 15*time.Minute || time.Until(exp) < 14*time.Minute {
		t.Fatalf("unexpected expiry %v", exp)
	}
	c, err := tm.Parse(tok, tokenTypeAccess)
	if err != nil {
		t.Fatal(err)
	}
	u, tn, s, err := c.ids()
	if err != nil || u != in.UserID || tn != in.TenantID || s != in.SessionID || c.Scope != "tenant" {
		t.Fatalf("claims mismatch: %+v", c)
	}
}

func TestParse_RejectsExpiredWrongTypeAndTampered(t *testing.T) {
	tm := newTM(secretA, nil)
	tm.now = func() time.Time { return time.Now().Add(-time.Hour) }
	old, _, _ := tm.IssueAccess(AccessTokenInput{UserID: uuid.New(), SessionID: uuid.New(), Scope: authz.ScopeTenant})
	tm.now = time.Now
	if _, err := tm.Parse(old, tokenTypeAccess); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	mfa, _ := tm.IssueMFAChallenge(uuid.New(), uuid.New(), "a@b.test", authz.ScopeTenant)
	if _, err := tm.Parse(mfa, tokenTypeAccess); !errors.Is(err, ErrTokenInvalid) {
		t.Fatal("an MFA challenge token must not be usable as an access token")
	}

	good, _, _ := tm.IssueAccess(AccessTokenInput{UserID: uuid.New(), SessionID: uuid.New(), Scope: authz.ScopeTenant})
	parts := strings.Split(good, ".")
	parts[1] = parts[1][:len(parts[1])-2] + "AA"
	if _, err := tm.Parse(strings.Join(parts, "."), tokenTypeAccess); err == nil {
		t.Fatal("tampered payload accepted")
	}
	if _, err := newTM(secretB, nil).Parse(good, tokenTypeAccess); err == nil {
		t.Fatal("token signed with another key accepted")
	}
}

func TestParse_RejectsAlgNone(t *testing.T) {
	tm := newTM(secretA, nil)
	c := Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: uuid.NewString(), Issuer: "iss", Audience: jwt.ClaimStrings{"aud"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}, Type: tokenTypeAccess}
	unsigned, _ := jwt.NewWithClaims(jwt.SigningMethodNone, c).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := tm.Parse(unsigned, tokenTypeAccess); err == nil {
		t.Fatal(`"alg: none" token accepted`)
	}
}

func TestKeyRotation(t *testing.T) {
	oldTM := newTM(secretA, nil)
	tok, _, _ := oldTM.IssueAccess(AccessTokenInput{UserID: uuid.New(), SessionID: uuid.New(), Scope: authz.ScopeTenant})
	rotated := newTM(secretB, secretA) // new key, old key still accepted
	if _, err := rotated.Parse(tok, tokenTypeAccess); err != nil {
		t.Fatalf("token from previous key rejected during rotation: %v", err)
	}
	afterRotation := newTM(secretB, nil)
	if _, err := afterRotation.Parse(tok, tokenTypeAccess); err == nil {
		t.Fatal("token from retired key accepted")
	}
}

func TestMFASetupRouteAllowList(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/v1/me/mfa/setup": true, "/api/v1/me/mfa/enable": true, "/api/v1/me": true,
		"/api/v1/auth/logout": true, "/api/v1/users": false, "/api/v1/me/sessions": false,
	} {
		if got := mfaSetupRoute(path); got != want {
			t.Errorf("mfaSetupRoute(%s) = %v, want %v", path, got, want)
		}
	}
}
