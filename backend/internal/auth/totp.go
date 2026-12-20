package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: HMAC-SHA1 is what RFC 6238 and authenticator apps use
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

// TOTP parameters (RFC 6238), compatible with common authenticator apps.
const (
	totpPeriod    = 30 * time.Second
	totpDigits    = 6
	totpSkew      = 1  // accepted steps before and after the current one
	totpSecretLen = 20 // 160 bits, as RFC 4226 recommends
	totpIssuer    = "whisker"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a random secret, base32-encoded without padding.
func newTOTPSecret() string {
	b := make([]byte, totpSecretLen)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

func totpStep(t time.Time) int64 { return t.Unix() / int64(totpPeriod/time.Second) }

// hotp computes RFC 4226 HOTP for counter, truncated to totpDigits.
func hotp(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter)) //nolint:gosec // G115: steps are positive
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, code%1_000_000)
}

// verifyTOTP checks code against the steps around now and returns the
// matched step, so the caller can refuse to accept it twice.
func verifyTOTP(secret, code string, now time.Time) (int64, bool) {
	key, err := b32.DecodeString(secret)
	if err != nil || len(code) != totpDigits {
		return 0, false
	}
	cur := totpStep(now)
	matched, ok := int64(0), false
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		// No early return: every candidate is computed (constant work).
		if subtle.ConstantTimeCompare([]byte(hotp(key, s)), []byte(code)) == 1 && !ok {
			matched, ok = s, true
		}
	}
	return matched, ok
}

// otpauthURI is the provisioning URI shown as a QR code.
func otpauthURI(username, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod/time.Second)))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + totpIssuer + ":" + username, RawQuery: q.Encode()}
	return u.String()
}
