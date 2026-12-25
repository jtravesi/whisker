package engine

import (
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/signin"
)

// past has all the values that the session had in a scan. A scanner repeats
// what it saw long before, so a value has to be found later too, when it is
// one of thousands: a signin.Hider cannot have that many. This one only finds
// them as they are or written for a URL.
type past struct {
	values map[string]bool
	// starts has the lengths of the values by how they start, from long to
	// short.
	starts map[string][]int
	full   bool
}

// startLen is the shortest value that is looked for.
const startLen = 6

func newPast() *past { return &past{values: map[string]bool{}, starts: map[string][]int{}} }

// add remembers a value. Short words are not, because many cookies have one,
// such as a language.
func (p *past) add(value string) {
	word := !strings.ContainsFunc(value, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') })
	if len(value) < startLen || len(value) < 16 && word {
		return
	}
	once := url.QueryEscape(value)
	for _, v := range []string{value, once, url.PathEscape(value), url.QueryEscape(once)} {
		if p.values[v] {
			continue
		}
		if len(p.values) >= maxSeen {
			p.full = true
			return
		}
		p.values[v] = true
		start := v[:startLen]
		if list := p.starts[start]; !slices.Contains(list, len(v)) {
			list = append(list, len(v))
			slices.SortFunc(list, func(a, b int) int { return b - a })
			p.starts[start] = list
		}
	}
}

// hide returns the text with [hidden] in the place of each value.
func (p *past) hide(text string) string {
	if p.full && text != "" {
		return hidden
	}
	var b strings.Builder
	done := 0
	for i := 0; i+startLen <= len(text); i++ {
		for _, n := range p.starts[text[i:i+startLen]] {
			if i+n <= len(text) && p.values[text[i:i+n]] {
				b.WriteString(text[done:i])
				b.WriteString(hidden)
				done = i + n
				i = done - 1
				break
			}
		}
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// tokenNameRE is the name of a value that an answer gives to go on signed in.
var tokenNameRE = regexp.MustCompile(`(?i)token|jwt|session|bearer`)

// tokens are those in an answer in JSON, such as the one that renews them.
func tokens(body []byte) []string {
	if !tokenNameRE.Match(body) && !strings.Contains(string(body), "eyJ") {
		return nil
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	return secrets(v, false, tokenNameRE, nil)
}

// secrets returns the texts of v that are a JWT, or that have the name of a
// secret around. named: v has one.
func secrets(v any, named bool, names *regexp.Regexp, out []string) []string {
	switch v := v.(type) {
	case string:
		if len(v) >= 16 && !strings.ContainsAny(v, " \n") && (named || tokenRE.MatchString(v)) && len(out) < maxTokens {
			out = append(out, v)
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(v)) {
			out = secrets(v[name], named || names.MatchString(name), names, out)
		}
	case []any:
		for _, in := range v {
			out = secrets(in, named, names, out)
		}
	}
	return out
}

// Hiding is what hides the credentials and the session in a text of a moment
// of the scan.
type Hiding struct {
	now    *signin.Hider
	keeper *Keeper
}

// Hide returns the text with [hidden] in the place of each value.
func (h Hiding) Hide(text string) string {
	text = h.now.Hide(text)
	h.keeper.mu.Lock()
	defer h.keeper.mu.Unlock()
	return h.keeper.past.hide(text)
}
