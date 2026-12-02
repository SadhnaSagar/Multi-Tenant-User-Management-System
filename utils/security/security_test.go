package security

import (
	"strings"
	"testing"
)

func TestPasswordPolicy_Validate(t *testing.T) {
	p := PasswordPolicy{MinLength: 10, RequireUpper: true, RequireLower: true, RequireNumber: true, RequireSymbol: true}
	cases := []struct {
		pw       string
		problems int
	}{
		{"Abcdef1!xy", 0},
		{"abcdef1!xy", 1},               // no upper
		{"ABCDEF1!XY", 1},               // no lower
		{"Abcdefgh!x", 1},               // no number
		{"Abcdefgh1x", 1},               // no symbol
		{"Ab1!", 1},                     // too short
		{"short", 4},                    // short, upper, number, symbol
		{strings.Repeat("Aa1!", 20), 1}, // > 72 bytes (bcrypt limit)
	}
	for _, c := range cases {
		if got := p.Validate(c.pw); len(got) != c.problems {
			t.Errorf("Validate(%q) = %v, want %d problems", c.pw, got, c.problems)
		}
	}
}

func TestPasswordPolicy_MergeTakesStricter(t *testing.T) {
	a := PasswordPolicy{MinLength: 8, RequireUpper: true}
	b := PasswordPolicy{MinLength: 12, RequireSymbol: true}
	m := a.Merge(b)
	if m.MinLength != 12 || !m.RequireUpper || !m.RequireSymbol || m.RequireNumber {
		t.Fatalf("unexpected merge: %+v", m)
	}
}

func TestHasher(t *testing.T) {
	h := NewHasher(10)
	hash, err := h.Hash("Secret#123")
	if err != nil {
		t.Fatal(err)
	}
	if !h.Compare(hash, "Secret#123") || h.Compare(hash, "secret#123") {
		t.Fatal("bcrypt compare mismatch")
	}
}

func TestEncryptor_RoundTripAndTamper(t *testing.T) {
	e, err := NewEncryptor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := e.Encrypt("JBSWY3DPEHPK3PXP")
	c2, _ := e.Encrypt("JBSWY3DPEHPK3PXP")
	if c1 == c2 {
		t.Fatal("nonce reuse: identical ciphertexts")
	}
	pt, err := e.Decrypt(c1)
	if err != nil || pt != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("round trip failed: %q %v", pt, err)
	}
	tampered := []byte(c1)
	tampered[len(tampered)-3] ^= 1
	if _, err := e.Decrypt(string(tampered)); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
	if _, err := NewEncryptor([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestTokens(t *testing.T) {
	a, b := RandomToken(32), RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatalf("weak tokens: %q %q", a, b)
	}
	if HashToken(a) == HashToken(b) || len(HashToken(a)) != 64 || !EqualHash(HashToken(a), HashToken(a)) {
		t.Fatal("token hashing broken")
	}
}

func TestBackupCodes(t *testing.T) {
	c := BackupCode()
	if len(c) != 9 || c[4] != '-' {
		t.Fatalf("unexpected format %q", c)
	}
	if NormalizeBackupCode(" "+strings.ToUpper(strings.ReplaceAll(c, "-", ""))+" ") != c {
		t.Fatal("normalisation should accept codes without dash and in upper case")
	}
}
