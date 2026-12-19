package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func newTestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewHasher(2)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	return h
}

func TestHashAndVerify(t *testing.T) {
	h := newTestHasher(t)
	ctx := context.Background()
	const pw = "correct horse battery staple"

	enc, err := h.Hash(ctx, pw)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("unexpected PHC prefix: %s", enc)
	}
	if strings.Contains(enc, pw) {
		t.Fatal("hash contains the password")
	}
	ok, err := h.Verify(ctx, enc, pw)
	if err != nil || !ok {
		t.Errorf("Verify(correct) = %v, %v; want true", ok, err)
	}
	ok, err = h.Verify(ctx, enc, pw+"x")
	if err != nil || ok {
		t.Errorf("Verify(wrong) = %v, %v; want false", ok, err)
	}

	other, err := h.Hash(ctx, pw)
	if err != nil {
		t.Fatal(err)
	}
	if other == enc {
		t.Error("two hashes of the same password are equal: salt not random")
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	h := newTestHasher(t)
	good, err := h.Hash(context.Background(), "some long password")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, "$")
	bad := []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=19456,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=18$m=19456,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=4194304,t=2,p=1$" + parts[4] + "$" + parts[5], // 4 GiB
		"$argon2id$v=19$m=19456,t=1000,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=19456,t=2,p=1$!!!$" + parts[5],
		"$argon2id$v=19$m=19456,t=2,p=1$" + parts[4] + "$",
	}
	for _, enc := range bad {
		if ok, err := h.Verify(context.Background(), enc, "some long password"); err == nil || ok {
			t.Errorf("Verify(%q) = %v, %v; want error", enc, ok, err)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		user, pw string
		want     error
	}{
		{"jose", "short", ErrPasswordTooShort},
		{"jose", strings.Repeat("a", 129), ErrPasswordTooLong},
		{"administrator", "Administrator", ErrPasswordIsUsername},
		{"jose", "twelve chars", nil},
		{"jose", strings.Repeat("é", 12), nil}, // counted in characters, not bytes
		{"jose", strings.Repeat("a", 128), nil},
	}
	for _, c := range cases {
		if err := ValidatePassword(c.user, c.pw); !errors.Is(err, c.want) {
			t.Errorf("ValidatePassword(%q, len %d) = %v, want %v", c.user, len(c.pw), err, c.want)
		}
	}
}

func TestTemporaryPassword(t *testing.T) {
	format := regexp.MustCompile(`^[a-km-zA-HJ-NP-Z2-9]{4}(-[a-km-zA-HJ-NP-Z2-9]{4}){3}$`)
	seen := map[string]bool{}
	for range 200 {
		p, err := GenerateTemporaryPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !format.MatchString(p) {
			t.Fatalf("temporary password %q has the wrong format", p)
		}
		if err := ValidatePassword("someone", p); err != nil {
			t.Fatalf("temporary password fails the policy: %v", err)
		}
		if seen[p] {
			t.Fatalf("duplicate temporary password %q", p)
		}
		seen[p] = true
	}
}

func TestValidateUsername(t *testing.T) {
	for _, ok := range []string{"jose", "a.b-c_d", "abc", strings.Repeat("a", 64)} {
		if err := ValidateUsername(ok); err != nil {
			t.Errorf("ValidateUsername(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ab", "Jose", "jo se", "josé", strings.Repeat("a", 65), "a/b"} {
		if err := ValidateUsername(bad); err == nil {
			t.Errorf("ValidateUsername(%q): expected error", bad)
		}
	}
}
