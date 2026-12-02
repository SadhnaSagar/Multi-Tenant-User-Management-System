// Package security holds the cryptographic primitives used across the app:
// password hashing and opaque (refresh) token generation and hashing.
package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

// MaxPasswordBytes is bcrypt's input limit; longer inputs are rejected
// instead of silently truncated.
const MaxPasswordBytes = 72

type Hasher struct{ cost int }

func NewHasher(cost int) *Hasher { return &Hasher{cost: cost} }

func (h *Hasher) Hash(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(b), nil
}

// Compare reports whether password matches hash (constant time).
func (h *Hasher) Compare(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// dummyHash lets login spend the same time whether or not the e-mail exists,
// preventing user enumeration through response timing.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("timing-equalizer-password"), bcrypt.DefaultCost)

func (h *Hasher) CompareDummy(password string) {
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
}

// PasswordPolicy is a tenant's password complexity rules.
type PasswordPolicy struct {
	MinLength     int  `json:"min_length" example:"8"`
	RequireUpper  bool `json:"require_upper" example:"true"`
	RequireLower  bool `json:"require_lower" example:"true"`
	RequireNumber bool `json:"require_number" example:"true"`
	RequireSymbol bool `json:"require_symbol" example:"false"`
}

// BasePolicy is the password policy applied to every account.
var BasePolicy = PasswordPolicy{MinLength: 8, RequireUpper: true, RequireLower: true, RequireNumber: true}

// Validate returns the list of unmet rules (empty = valid).
func (p PasswordPolicy) Validate(pw string) []string {
	var problems []string
	if len([]rune(pw)) < p.MinLength {
		problems = append(problems, fmt.Sprintf("must be at least %d characters", p.MinLength))
	}
	if len(pw) > MaxPasswordBytes {
		problems = append(problems, fmt.Sprintf("must be at most %d bytes", MaxPasswordBytes))
	}
	var upper, lower, number, symbol bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			number = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r) || unicode.IsSpace(r):
			symbol = true
		}
	}
	if p.RequireUpper && !upper {
		problems = append(problems, "must contain an uppercase letter")
	}
	if p.RequireLower && !lower {
		problems = append(problems, "must contain a lowercase letter")
	}
	if p.RequireNumber && !number {
		problems = append(problems, "must contain a number")
	}
	if p.RequireSymbol && !symbol {
		problems = append(problems, "must contain a symbol")
	}
	return problems
}

// ---------------------------------------------------------------------------
// Opaque tokens (refresh tokens)
// ---------------------------------------------------------------------------

// RandomToken returns a URL-safe random string with n bytes of entropy.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the SHA-256 hex digest of a high-entropy token. Only the
// hash is stored, so a database leak does not reveal usable tokens. (bcrypt is
// unnecessary here: tokens have 256 bits of entropy and must be looked up by hash.)
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
