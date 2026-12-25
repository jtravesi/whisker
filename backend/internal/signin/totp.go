package signin

import (
	"encoding/base32"
	"net/url"
	"strconv"
	"strings"
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// Seeds that applications give have 10 to 64 bytes.
const (
	minSeed = 5
	maxSeed = 128
)

// parseSeed reads a seed: Base32 text, with spaces or not, or an otpauth://
// address, which also says how to make the codes. It returns the seed as it
// is stored.
func parseSeed(s Secret, t TOTP) (Secret, TOTP, bool) {
	text := strings.TrimSpace(s.Reveal())
	if len(text) > maxValue {
		return "", t, false
	}
	if len(text) >= 10 && strings.EqualFold(text[:10], "otpauth://") {
		u, err := url.Parse(text)
		if err != nil || !strings.EqualFold(u.Host, "totp") {
			return "", t, false // hotp needs a counter that whisker does not keep
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return "", t, false
		}
		t = TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
		if v := q.Get("algorithm"); v != "" {
			t.Algorithm = strings.ReplaceAll(strings.ToUpper(v), "-", "")
		}
		for v, to := range map[string]*int{q.Get("digits"): &t.Digits, q.Get("period"): &t.Period} {
			if v == "" {
				continue
			}
			if *to, err = strconv.Atoi(v); err != nil {
				return "", t, false
			}
		}
		text = q.Get("secret")
	}
	text = strings.ToUpper(strings.TrimRight(strings.NewReplacer(" ", "", "-", "").Replace(text), "="))
	// Go decodes nothing of a last group whose length no encoder makes, and
	// authenticator apps do: its last character adds no whole byte.
	last := ""
	if n := len(text) % 8; n == 1 || n == 3 || n == 6 {
		text, last = text[:len(text)-1], text[len(text)-1:]
	}
	raw, err := base32NoPad.DecodeString(text)
	if err != nil || strings.Trim(last, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" || len(raw) < minSeed || len(raw) > maxSeed || !t.valid() {
		return "", t, false
	}
	return Secret(base32NoPad.EncodeToString(raw)), t, true
}

func (t TOTP) valid() bool {
	switch t.Algorithm {
	case "SHA1", "SHA256", "SHA512":
	default:
		return false
	}
	return (t.Digits == 6 || t.Digits == 8) && (t.Period == 30 || t.Period == 60)
}
