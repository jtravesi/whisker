package secrets

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	key, err := ParseKey(GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpen(t *testing.T) {
	b := newBox(t)
	plain := []byte("JBSWY3DPEHPK3PXP")
	aad := []byte("totp:user-1")

	c1, c2 := b.Seal(plain, aad), b.Seal(plain, aad)
	if bytes.Equal(c1, c2) {
		t.Fatal("two seals are identical: nonce not random")
	}
	if bytes.Contains(c1, plain) {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := b.Open(c1, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestOpenRejects(t *testing.T) {
	b := newBox(t)
	aad := []byte("totp:user-1")
	c := b.Seal([]byte("secret"), aad)

	tampered := bytes.Clone(c)
	tampered[len(tampered)-1] ^= 0x01
	badVersion := bytes.Clone(c)
	badVersion[0] = 0x02

	cases := map[string]struct {
		box *Box
		ct  []byte
		aad []byte
	}{
		"tampered":        {b, tampered, aad},
		"other row":       {b, c, []byte("totp:user-2")},
		"other key":       {newBox(t), c, aad},
		"unknown version": {b, badVersion, aad},
		"truncated":       {b, c[:10], aad},
		"empty":           {b, nil, aad},
	}
	for name, tc := range cases {
		if _, err := tc.box.Open(tc.ct, tc.aad); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: err = %v, want ErrDecrypt", name, err)
		}
	}
}

func TestParseKey(t *testing.T) {
	raw := bytes.Repeat([]byte{0xAB}, KeySize)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := ParseKey(enc.EncodeToString(raw)); err != nil || !bytes.Equal(key, raw) {
			t.Errorf("ParseKey(%v) = %v", enc, err)
		}
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(raw[:31]), base64.StdEncoding.EncodeToString(append(raw, 1))} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParseKey(%q) = %v, want ErrInvalidKey", bad, err)
		}
	}
}
