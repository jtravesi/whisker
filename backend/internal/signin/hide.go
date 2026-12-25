package signin

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// minAnywhere is how long a credential has to be to hide it wherever it
	// is. A shorter one is hidden only as the whole value of something:
	// otherwise, half of a page could be hidden.
	minAnywhere = 6
	// minWord is the same for the values of a session that are just letters,
	// such as a cookie that says "accepted".
	minWord = 16
	// maxSession bounds how many values of a session a Hider has. The target
	// chooses them.
	maxSession = 300
	// maxWork bounds what is compared for a text: about a second.
	maxWork = 1 << 25
)

// Hider hides the credentials and the session of a test user in a text,
// also when they are written for a URL, JSON, HTML or Base64 (F-008).
type Hider struct {
	// anywhere has them by their first byte, each list from long to short.
	anywhere [256][]string
	whole    []string
	// session is how many values of a session there are.
	session int
	// full: there were too many, so nothing can be shown any more.
	full bool
}

// Add adds credentials to hide.
func (h *Hider) Add(secrets ...string) {
	for _, s := range secrets {
		h.add(s, len(s) >= minAnywhere)
	}
}

// AddSession adds values of cookies and headers. Unlike the credentials,
// some are common words.
func (h *Hider) AddSession(values ...string) {
	for _, s := range values {
		word := !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') })
		if s == "" || slices.Contains(h.anywhere[s[0]], s) || slices.Contains(h.whole, s) {
			continue
		}
		if h.session >= maxSession {
			h.full = true
			return
		}
		h.session++
		h.add(s, len(s) >= minWord || (len(s) >= minAnywhere && !word))
	}
}

// HideAll hides every text from now on: something could not be remembered.
func (h *Hider) HideAll() { h.full = true }

func (h *Hider) add(s string, anywhere bool) {
	if s == "" {
		return
	}
	if !anywhere {
		if !slices.Contains(h.whole, s) {
			h.whole = append(h.whole, s)
		}
		return
	}
	for _, v := range append([]string{s}, encoded(s)...) {
		list := h.anywhere[v[0]]
		if !slices.Contains(list, v) {
			// The longest first, so that nothing is left of one that has
			// another.
			i, _ := slices.BinarySearchFunc(list, v, func(a, b string) int { return len(b) - len(a) })
			h.anywhere[v[0]] = slices.Insert(list, i, v)
		}
	}
}

// encoded returns what of s can be seen in the Base64 of a text that has it:
// it depends on where it starts, and the characters of its edges are shared
// with what is around.
func encoded(s string) []string {
	var out []string
	for offset := range 3 {
		b := make([]byte, offset, offset+len(s))
		b = append(b, s...)
		first := (offset*8 + 5) / 6
		last := len(b) * 8 / 6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if v := enc.EncodeToString(b)[first:last]; len(v) >= minAnywhere {
				out = append(out, v)
			}
		}
	}
	return out
}

// Hide returns the text with [hidden] in the place of each value.
func (h *Hider) Hide(text string) string {
	if h.full && text != "" {
		return hidden
	}
	left := maxWork
	var b strings.Builder
	done := 0
	for i := 0; i < len(text); {
		n := h.at(text, i, &left)
		if left < 0 {
			return hidden // the target made it so that it takes too long
		}
		if n == 0 {
			i++
			continue
		}
		b.WriteString(text[done:i])
		b.WriteString(hidden)
		i += n
		done = i
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// at returns the length of the value that starts at i, or 0.
func (h *Hider) at(text string, i int, left *int) int {
	most := 0
	try := func(first byte) {
		for _, s := range h.anywhere[first] {
			most = max(most, match(text[i:], s, left))
		}
	}
	// The first byte is enough to know which ones can be there, but it can be
	// written in several ways.
	try(text[i])
	if special(text[i]) {
		var tried [len(styles)]byte
		for n, st := range styles {
			r, _ := st.read(text[i:])
			if tried[n] = r[0]; r[0] != text[i] && !slices.Contains(tried[:n], r[0]) {
				try(r[0])
			}
			if r == "+" || text[i] == '+' {
				try(' ')
			}
		}
	}
	if most > 0 || len(h.whole) == 0 || !opens(text[:i]) {
		return most
	}
	for _, s := range h.whole {
		if n := match(text[i:], s, left); n > 0 && closes(text[i+n:]) {
			return n
		}
	}
	return 0
}

// opens and closes say whether a value of a field, a header or a parameter
// can start and end there.
func opens(before string) bool {
	before = strings.TrimRight(before, " ")
	return before == "" || strings.ContainsRune("=:\"'>;,[\n", rune(before[len(before)-1]))
}

func closes(after string) bool {
	return after == "" || strings.ContainsRune("&\"';,<}]\r\n", rune(after[0])) || strings.HasPrefix(after, `\"`)
}

// style is a way to write a value: for a URL, once or several times, for JSON
// or for HTML.
type style struct {
	url        int
	json, html bool
}

var styles = [...]style{{url: 1}, {url: 2}, {url: 3}, {json: true}, {html: true}, {url: 1, json: true, html: true}}

// read returns what the start of a text says, and how much of it that takes. A
// value may have a % or a & that is not the start of anything.
func (st style) read(text string) (string, int) {
	switch c := text[0]; {
	case c == '%' && st.url > 0:
		i := 1
		for n := 1; n < st.url && strings.HasPrefix(text[i:], "25") && len(text) >= i+4 && isHex(text[i+2]) && isHex(text[i+3]); n++ {
			i += 2
		}
		if len(text) >= i+2 {
			if v, err := strconv.ParseUint(text[i:i+2], 16, 8); err == nil {
				return string([]byte{byte(v)}), i + 2
			}
		}
	case c == '\\' && st.json, c == '&' && st.html:
		// A whole character may be written as one: é, &#233; or \u00e9.
		if r, size := unescape(text); size > 0 && r != utf8.RuneError {
			return string(r), size
		}
	}
	return text[:1], 1
}

// special says whether a character may be the start of another one, written in
// some way.
func special(c byte) bool { return c == '%' || c == '&' || c == '\\' || c == '+' }

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// match returns how much of the start of text is s, written in any way. It
// takes from left what it reads.
func match(text, s string, left *int) int {
	// Up to the first place that can be read in several ways, all of them are
	// the same.
	same := 0
	for *left--; same < len(s) && same < len(text) && !special(text[same]); same++ {
		if *left--; text[same] != s[same] {
			return 0
		}
	}
	if same == len(s) || same == len(text) {
		if same < len(s) {
			return 0
		}
		return same
	}
	most := 0
	if strings.HasPrefix(text, s) {
		most = len(s)
	}
	for _, st := range styles {
		done, n := same, same
		for done < len(s) && n < len(text) {
			*left--
			got, size := st.read(text[n:])
			switch {
			case strings.HasPrefix(s[done:], got):
				done += len(got)
			case got == "+" && st.url > 0 && s[done] == ' ':
				done++
			case s[done] == text[n]:
				// Something of the value that looks written, and is not.
				done, size = done+1, 1
			default:
				size = 0
			}
			if size == 0 {
				break
			}
			n += size
		}
		if done == len(s) {
			most = max(most, n)
		}
	}
	return most
}

var entities = map[string]rune{
	"&amp;": '&', "&lt;": '<', "&gt;": '>', "&quot;": '"', "&apos;": '\'', "&nbsp;": '\u00a0',
}

var jsonEscapes = map[byte]rune{'"': '"', '\\': '\\', '/': '/', 'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', '\'': '\''}

// unescape reads a character written for JSON, JavaScript or HTML.
func unescape(text string) (rune, int) {
	switch {
	case strings.HasPrefix(text, `\u`) && len(text) >= 6:
		v, err := strconv.ParseUint(text[2:6], 16, 16)
		if err != nil {
			return 0, 0
		}
		if v >= 0xd800 && v < 0xdc00 && len(text) >= 12 && text[6:8] == `\u` {
			if low, err := strconv.ParseUint(text[8:12], 16, 16); err == nil && low >= 0xdc00 && low < 0xe000 {
				return rune((v-0xd800)<<10+(low-0xdc00)) + 0x10000, 12
			}
		}
		return rune(v), 6
	case strings.HasPrefix(text, `\x`) && len(text) >= 4:
		if v, err := strconv.ParseUint(text[2:4], 16, 8); err == nil {
			return rune(v), 4
		}
	case strings.HasPrefix(text, `\`) && len(text) >= 2:
		if r, ok := jsonEscapes[text[1]]; ok {
			return r, 2
		}
	case strings.HasPrefix(text, "&"):
		end := strings.IndexByte(text[:min(len(text), 12)], ';')
		if end < 0 {
			return 0, 0
		}
		if r, ok := entities[strings.ToLower(text[:end+1])]; ok {
			return r, end + 1
		}
		digits, ok := strings.CutPrefix(text[:end], "&#")
		if !ok {
			return 0, 0
		}
		base := 10
		if len(digits) > 1 && (digits[0] == 'x' || digits[0] == 'X') {
			digits, base = digits[1:], 16
		}
		if v, err := strconv.ParseUint(digits, base, 21); err == nil {
			return rune(v), end + 1
		}
	}
	return 0, 0
}
