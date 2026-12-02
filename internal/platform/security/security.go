// Package security holds the cryptographic primitives used across the app:
// password hashing, opaque token generation, token hashing and encryption of
// secrets at rest.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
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

// BasePolicy is the platform-wide minimum, applied on top of tenant policies.
var BasePolicy = PasswordPolicy{MinLength: 8, RequireUpper: true, RequireLower: true, RequireNumber: true}

// Merge returns the stricter combination of two policies.
func (p PasswordPolicy) Merge(o PasswordPolicy) PasswordPolicy {
	if o.MinLength > p.MinLength {
		p.MinLength = o.MinLength
	}
	p.RequireUpper = p.RequireUpper || o.RequireUpper
	p.RequireLower = p.RequireLower || o.RequireLower
	p.RequireNumber = p.RequireNumber || o.RequireNumber
	p.RequireSymbol = p.RequireSymbol || o.RequireSymbol
	return p
}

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
// Opaque tokens (refresh tokens, invitation/reset links, API keys)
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

// EqualHash compares two token hashes in constant time.
func EqualHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// BackupCode returns a human-friendly one-time recovery code like "k7f3-9xqp".
func BackupCode() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789" // no ambiguous chars
	b := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	var sb strings.Builder
	for i, v := range b {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	return sb.String()
}

// NormalizeBackupCode makes user input comparable to issued codes.
func NormalizeBackupCode(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if len(s) == 8 && !strings.Contains(s, "-") {
		s = s[:4] + "-" + s[4:]
	}
	return s
}

// ---------------------------------------------------------------------------
// Encryption at rest (AES-256-GCM)
// ---------------------------------------------------------------------------

type Encryptor struct{ aead cipher.AEAD }

func NewEncryptor(key []byte) (*Encryptor, error) {
	if len(key) != 32 {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Encryptor{aead: aead}, nil
}

// Encrypt returns base64(nonce || ciphertext).
func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := e.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

func (e *Encryptor) Decrypt(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	ns := e.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := e.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
