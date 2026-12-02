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

func TestTokens(t *testing.T) {
	a, b := RandomToken(32), RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatalf("weak tokens: %q %q", a, b)
	}
	if HashToken(a) == HashToken(b) || len(HashToken(a)) != 64 || HashToken(a) != HashToken(string([]byte(a))) {
		t.Fatal("token hashing broken")
	}
}
