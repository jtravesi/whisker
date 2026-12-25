package engine

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// attempt is a request that had a credential: sending it again could lock the
// account.
type attempt struct {
	method string
	page   string
	// field is the name of the one with the credential, or empty if it is not
	// known. In some APIs, such as GraphQL, all goes to the same address.
	field string
}

func pageOf(u *url.URL) string {
	return scope.Location{Host: hostOf(u), Path: u.Path}.Page()
}

// newAttempt reads a request, if it has a credential.
func newAttempt(method string, u *url.URL, body []byte, secret func(string) bool) (attempt, bool) {
	a := attempt{method: method, page: pageOf(u)}
	text := string(body)
	if text == "" {
		return a, false
	}
	var v any
	if json.Unmarshal(body, &v) == nil {
		a.field = fieldWith(v, secret)
	} else if form, err := url.ParseQuery(text); err == nil {
		for name, values := range form {
			if slices.ContainsFunc(values, secret) {
				a.field = name
			}
		}
	}
	return a, a.field != "" || secret(text)
}

func fieldWith(v any, secret func(string) bool) string {
	switch v := v.(type) {
	case map[string]any:
		for name, in := range v {
			if s, ok := in.(string); ok && secret(s) {
				return name
			}
			if f := fieldWith(in, secret); f != "" {
				return f
			}
		}
	case []any:
		for _, in := range v {
			if f := fieldWith(in, secret); f != "" {
				return f
			}
		}
	}
	return ""
}

// same says whether another request would try to sign in too.
func (a attempt) same(method string, u *url.URL, body []byte) bool {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || a.page != pageOf(u) {
		return false
	}
	return a.field == "" || strings.Contains(string(body), a.field) || strings.Contains(loose(body), a.field)
}

// loose reads what a body has written for a URL. An attack may have broken the
// rest, so what cannot be read stays.
func loose(body []byte) string {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '%' && i+2 < len(body) {
			if c, err := hex.DecodeString(string(body[i+1 : i+3])); err == nil {
				b.WriteByte(c[0])
				i += 2
				continue
			}
		}
		b.WriteByte(body[i])
	}
	return b.String()
}
