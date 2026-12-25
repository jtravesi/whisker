package signin

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: what most applications use for one-time codes (RFC 6238)
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"
)

// Counter is the number of the code that is valid at a moment. Each code has
// its own, so it also tells which one was the last to be used.
func (t TOTP) Counter(now time.Time) int64 { return now.Unix() / int64(t.Period) }

// Ends is when a code stops being valid.
func (t TOTP) Ends(counter int64) time.Time { return time.Unix((counter+1)*int64(t.Period), 0) }

// Code returns a one-time code (RFC 6238) from a seed as it is stored.
func (t TOTP) Code(seed Secret, counter int64) (Secret, error) {
	key, err := base32NoPad.DecodeString(seed.Reveal())
	if err != nil || len(key) == 0 || counter < 0 || !t.valid() {
		return "", errors.New("invalid seed of one-time codes") // never what it is
	}
	algorithm := map[string]func() hash.Hash{"SHA1": sha1.New, "SHA256": sha256.New, "SHA512": sha512.New}[t.Algorithm]
	mac := hmac.New(algorithm, key)
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(counter))) //nolint:gosec // G115: not negative
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	mod := uint32(1)
	for range t.Digits {
		mod *= 10
	}
	return Secret(fmt.Sprintf("%0*d", t.Digits, n%mod)), nil
}
