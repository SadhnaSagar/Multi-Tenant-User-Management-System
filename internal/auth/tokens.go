// Package auth implements authentication: login (+MFA), JWT access tokens,
// rotating refresh tokens, sessions, password management and the
// authentication middleware.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/authz"
)

const (
	tokenTypeAccess = "access"
	tokenTypeMFA    = "mfa"
)

// Claims of access and MFA-challenge tokens. Permissions are deliberately NOT
// embedded: they are resolved per request (Redis-cached) so that revoking a
// permission takes effect immediately instead of when the token expires.
type Claims struct {
	jwt.RegisteredClaims
	Type     string `json:"typ"`
	TenantID string `json:"tid,omitempty"`
	Session  string `json:"sid,omitempty"`
	Scope    string `json:"scope"`
	Email    string `json:"email"`
	Platform bool   `json:"pa,omitempty"`        // platform admin
	MFASetup bool   `json:"mfa_setup,omitempty"` // must enroll in MFA before using the API
}

// TokenManager signs and verifies JWTs (HS256). It supports key rotation:
// tokens are signed with the current key (kid header) and verified against
// the current or previous key.
type TokenManager struct {
	issuer, audience string
	currentKID       string
	keys             map[string][]byte
	accessTTL        time.Duration
	mfaTTL           time.Duration
	now              func() time.Time
}

func NewTokenManager(secret, previousSecret []byte, issuer, audience string, accessTTL, mfaTTL time.Duration) *TokenManager {
	tm := &TokenManager{issuer: issuer, audience: audience, keys: map[string][]byte{},
		accessTTL: accessTTL, mfaTTL: mfaTTL, now: time.Now}
	tm.currentKID = keyID(secret)
	tm.keys[tm.currentKID] = secret
	if len(previousSecret) > 0 {
		tm.keys[keyID(previousSecret)] = previousSecret
	}
	return tm
}

func keyID(secret []byte) string {
	sum := sha256.Sum256(secret)
	return hex.EncodeToString(sum[:4])
}

func (tm *TokenManager) AccessTTL() time.Duration { return tm.accessTTL }

// AccessTokenInput describes the subject of a new access token.
type AccessTokenInput struct {
	UserID    uuid.UUID
	Email     string
	TenantID  uuid.UUID // Nil for platform scope
	SessionID uuid.UUID
	Scope     authz.Scope
	Platform  bool
	MFASetup  bool
}

func (tm *TokenManager) IssueAccess(in AccessTokenInput) (string, time.Time, error) {
	now := tm.now()
	exp := now.Add(tm.accessTTL)
	c := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: in.UserID.String(), Issuer: tm.issuer, Audience: jwt.ClaimStrings{tm.audience},
			IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp), ID: uuid.NewString(),
		},
		Type: tokenTypeAccess, Session: in.SessionID.String(), Scope: string(in.Scope),
		Email: in.Email, Platform: in.Platform, MFASetup: in.MFASetup,
	}
	if in.TenantID != uuid.Nil {
		c.TenantID = in.TenantID.String()
	}
	s, err := tm.sign(c)
	return s, exp, err
}

// IssueMFAChallenge creates a short-lived token proving the password step
// succeeded; it can only be exchanged at /auth/login/mfa.
func (tm *TokenManager) IssueMFAChallenge(userID, tenantID uuid.UUID, email string, scope authz.Scope) (string, error) {
	now := tm.now()
	c := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: userID.String(), Issuer: tm.issuer, Audience: jwt.ClaimStrings{tm.audience},
			IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(tm.mfaTTL)), ID: uuid.NewString(),
		},
		Type: tokenTypeMFA, Scope: string(scope), Email: email,
	}
	if tenantID != uuid.Nil {
		c.TenantID = tenantID.String()
	}
	return tm.sign(c)
}

func (tm *TokenManager) sign(c Claims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	t.Header["kid"] = tm.currentKID
	s, err := t.SignedString(tm.keys[tm.currentKID])
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}
	return s, nil
}

var (
	ErrTokenExpired = errors.New("token expired")
	ErrTokenInvalid = errors.New("token invalid")
)

// Parse verifies signature, algorithm, issuer, audience, expiry and type.
func (tm *TokenManager) Parse(raw, wantType string) (*Claims, error) {
	c := &Claims{}
	_, err := jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, ok := tm.keys[kid]
		if !ok {
			return nil, fmt.Errorf("unknown key id %q", kid)
		}
		return key, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(tm.issuer),
		jwt.WithAudience(tm.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(tm.now),
	)
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrTokenExpired
		}
		return nil, ErrTokenInvalid
	}
	if c.Type != wantType {
		return nil, ErrTokenInvalid
	}
	return c, nil
}

// ids extracts typed identifiers from verified claims.
func (c *Claims) ids() (user, tenant, session uuid.UUID, err error) {
	if user, err = uuid.Parse(c.Subject); err != nil {
		return
	}
	if c.TenantID != "" {
		if tenant, err = uuid.Parse(c.TenantID); err != nil {
			return
		}
	}
	if c.Session != "" {
		session, err = uuid.Parse(c.Session)
	}
	return
}
