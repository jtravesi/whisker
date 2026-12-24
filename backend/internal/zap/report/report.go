// Package report is what the program in the ZAP image (internal/zap/driver)
// and the worker's adapter (internal/zap) say to each other: the job's
// settings in one direction, and lines of JSON in the other.
//
// The program runs next to the scanned application's content, so the adapter
// does not trust it: both sides use the same functions here, and the adapter
// applies them again.
package report

import (
	"encoding/json"
	"mime"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

const (
	// ConfigEnv is the variable with the Config of the job.
	ConfigEnv = "WHISKER_ZAP_JOB"
	// ScanDir is where the job has the folder with its socket.
	ScanDir = "/scan"

	// MaxMessage bounds a stored request or response (F-013).
	MaxMessage = 16 << 10
	// MaxURLs is how many affected URLs a finding keeps (F-011).
	MaxURLs = 500
	// MaxEvidence and MaxParam bound those texts, in bytes.
	MaxEvidence = 1 << 10
	MaxParam    = 256
)

// Config is what the program needs to know of a job.
type Config struct {
	StartURL string `json:"start_url"`
	// Scope keeps ZAP from trying what the gateway would block. Without it,
	// the gateway blocks all the same.
	Hosts    []scope.Host `json:"hosts"`
	Allowed  []string     `json:"allowed_paths,omitempty"`
	Excluded []string     `json:"excluded_paths,omitempty"`
	// Full adds the active scan, and lets the crawl send forms.
	Full bool `json:"full"`
	// Passive, Active and Helpers are the rules to run. Helpers only prepare
	// the active ones.
	Passive []int `json:"passive"`
	Active  []int `json:"active"`
	Helpers []int `json:"helpers"`
	// Limits, in seconds: Crawl to find pages, Total for the whole scan, and
	// Collect to write what it found after it.
	Crawl       int64 `json:"crawl"`
	Total       int64 `json:"total"`
	Collect     int64 `json:"collect"`
	MemoryBytes int64 `json:"memory_bytes"`
	OutputBytes int64 `json:"output_bytes"`
}

// Line is one line of the output: exactly one of its fields is set. Start
// comes first, then Progress while it runs, then every Finding, then End.
type Line struct {
	Start    *Start    `json:"start,omitempty"`
	Progress *Progress `json:"progress,omitempty"`
	Finding  *Finding  `json:"finding,omitempty"`
	End      *End      `json:"end,omitempty"`
}

// Start says what the image has.
type Start struct {
	Version string `json:"version"`
	// Rules are all those of the image, for `make check`.
	Rules []int `json:"rules"`
}

// Phase is what a job is doing.
type Phase string

// Phases, in order (F-007).
const (
	Crawling Phase = "crawling"
	Passive  Phase = "passive"
	Active   Phase = "active"
)

// Progress is how a running job goes.
type Progress struct {
	Phase Phase `json:"phase"`
	// URLs of the scope found so far.
	URLs int `json:"urls"`
}

// Finding is what one rule found in one place.
type Finding struct {
	Rule int `json:"rule"`
	// Method, URL, Param and the messages are those of one of the cases.
	Method   string  `json:"method"`
	URL      string  `json:"url"`
	Param    string  `json:"param"`
	Evidence string  `json:"evidence"`
	Request  Message `json:"request"`
	Response Message `json:"response"`
	// Confidence is high, medium or low.
	Confidence string `json:"confidence"`
	// URLs affected, at most MaxURLs, and how many there were.
	URLs     []string `json:"urls"`
	URLTotal int      `json:"url_total"`
}

// Reasons why a job ended before finishing.
const (
	StoppedTime   = "time"
	StoppedSpace  = "space"
	StoppedOutput = "output"
	// StoppedError: ZAP no longer said how it was going.
	StoppedError = "error"
)

// End closes the output: without it, the job did not finish.
type End struct {
	// Stopped is empty if the job did everything.
	Stopped string `json:"stopped,omitempty"`
	// Unreached is the gateway's reason when the start URL never gave a
	// response. There are no findings then.
	Unreached string `json:"unreached,omitempty"`
	// Rules that ran until the end.
	Rules []int `json:"rules"`
	URLs  int   `json:"urls"`
	// NoBrowser: the headless browser did not work.
	NoBrowser bool `json:"no_browser,omitempty"`
}

// Location is a URL as whisker compares it.
type Location struct {
	// Text is the URL to show, without fragment.
	Text string
	Host scope.Host
	// Path is decoded; Escaped is as it was sent.
	Path, Escaped string
}

// Locate reads a URL that ZAP requested. Unlike scope.ParseURL, it takes any
// path: attacks are part of it.
func Locate(raw string) (Location, bool) {
	raw, _, _ = strings.Cut(raw, "#")
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || !utf8.ValidString(raw) {
		return Location{}, false
	}
	port := map[string]int{"http": 80, "https": 443}[u.Scheme]
	if port == 0 {
		return Location{}, false
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return Location{}, false
		}
	}
	h, err := scope.ParseHost(u.Hostname(), port)
	if err != nil {
		return Location{}, false
	}
	if u.Path == "" {
		u.Path = "/"
	}
	// Written again, so that nothing in it is a space or a control character.
	u.RawQuery = escapeQuery(u.RawQuery)
	text := u.String()
	if len(text) > scope.MaxURLBytes {
		u.RawQuery = ""
		text = u.String()
	}
	if len(text) > scope.MaxURLBytes || !utf8.ValidString(u.Path) || strings.ContainsRune(u.Path, 0) {
		// The path says nothing useful in that case, but the host does.
		return Location{}, false
	}
	return Location{Text: text, Host: h, Path: u.Path, Escaped: u.EscapedPath()}, true
}

func escapeQuery(q string) string {
	var b strings.Builder
	for i := range len(q) {
		if c := q[i]; c <= ' ' || c > '~' {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)+0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// HostPort is the host as the fingerprints and Page have it.
func (l Location) HostPort() string {
	name := l.Host.Name
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	return name + ":" + strconv.Itoa(l.Host.Port)
}

// Page names the page of a URL, whatever its parameters: two orders are the
// same page.
func (l Location) Page() string { return l.HostPort() + scope.PathTemplate(l.Path) }

// Message is a request or a response, as whisker stores it.
type Message struct {
	// Text has the headers and, unless it is binary, the body.
	Text string `json:"text"`
	// Cut: the text goes on, but whisker does not keep the rest.
	Cut bool `json:"cut,omitempty"`
	// BinaryType and BinarySize describe a body that is not text.
	BinaryType string `json:"binary_type,omitempty"`
	BinarySize int64  `json:"binary_size,omitempty"`
}

// Masked replaces the values that nobody should read later.
const Masked = "[masked]"

// NewMessage prepares a message, and returns also the values it masked.
func NewMessage(head, body string) (Message, []string) {
	head, secrets := mask(strings.TrimRight(head, "\r\n"))
	m := Message{}
	if body != "" {
		if kind, binary := binaryType(head, body); binary {
			m.BinaryType, m.BinarySize = kind, int64(len(body))
			body = ""
		}
	}
	m.Text = head
	if body != "" {
		m.Text += "\n\n" + body
	}
	return m.trim(), secrets
}

// Clean applies the same rules to a message that came from a job, and returns
// also the values it masked.
func (m Message) Clean() (Message, []string) {
	head, body, both := strings.Cut(text(m.Text), "\n\n")
	head, secrets := mask(head)
	m.Text = head
	if both {
		m.Text += "\n\n" + body
	}
	m.BinaryType, m.BinarySize = Cut(text(m.BinaryType), 128), max(m.BinarySize, 0)
	return m.trim(), secrets
}

func (m Message) trim() Message {
	m.Text = text(m.Text)
	if len(m.Text) > MaxMessage {
		m.Text, m.Cut = Cut(m.Text, MaxMessage), true
	}
	return m
}

// Text returns s as a finding can have it: valid, and without control
// characters other than tabs and line breaks.
func Text(s string) string { return text(s) }

func text(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		if (r < ' ' && r != '\n' && r != '\t') || (r >= 0x7f && r < 0xa0) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// Cut returns at most n bytes of s, in whole characters.
func Cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// mask hides the values of cookies and credentials in the headers. It keeps
// the names and attributes of cookies and the kind of credentials.
func mask(head string) (string, []string) {
	var secrets []string
	hide := func(v string) string {
		if v != "" && v != Masked {
			secrets = append(secrets, v)
		}
		return Masked
	}
	cookie := func(pair string) string {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			// A cookie without a name: all of it is its value.
			if strings.TrimSpace(pair) == "" {
				return pair
			}
			return hide(strings.TrimSpace(pair))
		}
		return name + "=" + hide(strings.TrimSpace(value))
	}
	lines := strings.Split(text(head), "\n")
	hidden := false
	for i, line := range lines {
		if i == 0 {
			continue
		}
		// A header that goes on in the next line.
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if hidden {
				lines[i] = " " + hide(strings.TrimSpace(line))
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		hidden = false
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "cookie":
			parts := strings.Split(value, ";")
			for j, p := range parts {
				parts[j] = cookie(p)
			}
			value = strings.Join(parts, ";")
		case "set-cookie":
			first, attrs, more := strings.Cut(value, ";")
			value = cookie(first)
			if more {
				value += ";" + attrs
			}
		case "authorization", "proxy-authorization":
			if kind, secret, ok := strings.Cut(value, " "); ok {
				value = kind + " " + hide(strings.TrimSpace(secret))
			} else {
				value = hide(value)
			}
		default:
			continue
		}
		hidden = true
		lines[i] = name + ": " + value
	}
	return strings.Join(lines, "\n"), secrets
}

// HideIn masks in s the values that were masked in its messages.
func HideIn(s string, secrets []string) string {
	// The longest first: one may be part of another.
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, v := range secrets {
		// Shorter ones say nothing, and appear anywhere.
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, Masked)
		}
	}
	return s
}

// binaryType says whether a body is not text, and its type.
func binaryType(head, body string) (string, bool) {
	kind := ""
	for _, line := range strings.Split(head, "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "content-type") {
			kind, _, _ = mime.ParseMediaType(value)
			break
		}
	}
	major, minor, _ := strings.Cut(kind, "/")
	switch {
	case major == "text", strings.HasSuffix(minor, "json"), strings.HasSuffix(minor, "xml"),
		slices.Contains([]string{"javascript", "ecmascript", "x-javascript", "x-www-form-urlencoded", "graphql", "yaml", "x-yaml"}, minor):
		return "", false
	case slices.Contains([]string{"image", "audio", "video", "font"}, major):
		return kind, true
	}
	// No type, or one that may be anything.
	sample := Cut(body, 4<<10)
	if strings.ContainsRune(sample, 0) || strings.ContainsRune(sample, utf8.RuneError) || !utf8.ValidString(sample) {
		if kind == "" {
			kind = "application/octet-stream"
		}
		return kind, true
	}
	return "", false
}

// Last returns the last progress in the output of a running job, which may
// end in the middle of a line.
func Last(output []byte) (Progress, bool) {
	var found Progress
	ok := false
	for line := range strings.Lines(string(output)) {
		var l Line
		if strings.HasSuffix(line, "\n") && strings.HasPrefix(line, `{"progress":`) && json.Unmarshal([]byte(line), &l) == nil && l.Progress != nil {
			found, ok = *l.Progress, true
		}
	}
	return found, ok
}
