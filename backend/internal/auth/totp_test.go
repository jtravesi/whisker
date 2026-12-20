package auth

import (
	"net/url"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1, secret "12345678901234567890". The RFC lists
// 8-digit codes; the 6-digit codes are their last six digits.
func TestHOTPMatchesRFC6238Vectors(t *testing.T) {
	key := []byte("12345678901234567890")
	vectors := map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	}
	for unix, want := range vectors {
		if got := hotp(key, totpStep(time.Unix(unix, 0))); got != want {
			t.Errorf("T=%d: code = %s, want %s", unix, got, want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1111111109, 0)
	key, _ := b32.DecodeString(secret)
	cur := totpStep(now)

	for _, delta := range []int64{-1, 0, 1} {
		step, ok := verifyTOTP(secret, hotp(key, cur+delta), now)
		if !ok || step != cur+delta {
			t.Errorf("delta %d: ok=%v step=%d", delta, ok, step)
		}
	}
	for _, delta := range []int64{-2, 2} {
		if _, ok := verifyTOTP(secret, hotp(key, cur+delta), now); ok {
			t.Errorf("delta %d accepted, want rejected", delta)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := verifyTOTP(secret, bad, now); ok {
			t.Errorf("code %q accepted", bad)
		}
	}
	if _, ok := verifyTOTP("not base32!", hotp(key, cur), now); ok {
		t.Error("invalid secret accepted")
	}
}

func TestNewTOTPSecret(t *testing.T) {
	s := newTOTPSecret()
	raw, err := b32.DecodeString(s)
	if err != nil || len(raw) != totpSecretLen {
		t.Fatalf("secret %q: %v, %d bytes", s, err, len(raw))
	}
	if newTOTPSecret() == s {
		t.Fatal("two secrets are equal")
	}
}

func TestOtpauthURI(t *testing.T) {
	u, err := url.Parse(otpauthURI("jose.l", "JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/whisker:jose.l" {
		t.Errorf("unexpected URI %s", u)
	}
	q := u.Query()
	if q.Get("secret") != "JBSWY3DPEHPK3PXP" || q.Get("issuer") != "whisker" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("unexpected query %v", q)
	}
}
