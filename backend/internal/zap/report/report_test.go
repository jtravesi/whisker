package report

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func same(s string) string { return s }

func TestMessagesAreMasked(t *testing.T) {
	m, secrets := NewMessage("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nCookie: sid=s3cr3t-1; theme=dark; lonely-value\r\n"+
		"AUTHORIZATION: Bearer s3cr3t-2\r\nProxy-Authorization: s3cr3t-3\r\nX-Other: Cookie: no\r\nAuthorization: Digest user=a,\r\n  response=s3cr3t-4\r\n\r\n", "a=1", same)
	want := "GET http://a.example/ HTTP/1.1\nHost: a.example\nCookie: sid=[masked]; theme=[masked];[masked]\n" +
		"AUTHORIZATION: Bearer [masked]\nProxy-Authorization: [masked]\nX-Other: Cookie: no\nAuthorization: Digest [masked]\n [masked]\n\na=1"
	if m.Text != want || m.Cut {
		t.Errorf("request = %q", m.Text)
	}
	if again, _ := m.Clean(); again != m {
		t.Errorf("cleaning it again changed it: %q", again.Text)
	}
	if got := HideIn("the page has s3cr3t-1 and dark", secrets); got != "the page has [masked] and [masked]" {
		t.Errorf("evidence = %q", got)
	}
	m, _ = NewMessage("HTTP/1.1 200 OK\r\nSet-Cookie: sid=s3cr3t; Path=/; HttpOnly\r\nset-cookie: other=s3cr3t\r\n\r\n", "", same)
	if want := "HTTP/1.1 200 OK\nSet-Cookie: sid=[masked]; Path=/; HttpOnly\nset-cookie: other=[masked]"; m.Text != want {
		t.Errorf("response = %q", m.Text)
	}
	// A job that does not mask changes nothing.
	if got, found := (Message{Text: "GET / HTTP/1.1\r\nCookie: sid=s3cr3t\r\n\r\nbody"}).Clean(); len(found) != 1 || strings.Contains(got.Text, "s3cr3t") || !strings.HasSuffix(got.Text, "\n\nbody") {
		t.Errorf("cleaned = %q", got.Text)
	}
}

// What was hidden stays readable, and is not taken for the value of a cookie.
func TestMessagesOfATestUser(t *testing.T) {
	hide := func(s string) string { return strings.ReplaceAll(s, "t0k3n", Hidden) }
	m, secrets := NewMessage("GET /t0k3n HTTP/1.1\r\nCookie: sid=t0k3n; theme=dark\r\nAuthorization: Bearer t0k3n\r\n\r\n", "a=t0k3n", hide)
	if want := "GET /[hidden] HTTP/1.1\nCookie: sid=[hidden]; theme=[masked]\nAuthorization: Bearer [hidden]\n\na=[hidden]"; m.Text != want {
		t.Errorf("request = %q, want %q", m.Text, want)
	}
	if !slices.Equal(secrets, []string{"dark"}) {
		t.Errorf("secrets = %q", secrets)
	}
	// A value in the place where the text is cut does not lose its end, by
	// which nobody would know it.
	for _, n := range []int{MaxMessage, maxHidden} {
		for i := range len("t0k3n") {
			body := strings.Repeat("a", n-i) + "t0k3n" + strings.Repeat("b", n)
			if m, _ := NewMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", body, hide); !m.Cut || strings.Contains(m.Text, "t0") {
				t.Errorf("cut at %d, %d before: %.10q", n, i, m.Text[len(m.Text)-10:])
			}
		}
	}
}

func TestMessageBodies(t *testing.T) {
	head := func(kind string) string { return "HTTP/1.1 200 OK\r\nContent-Type: " + kind + "\r\n\r\n" }
	for _, x := range []struct {
		kind, body, text, binary string
	}{
		{"text/html; charset=utf-8", "<b>", "<b>", ""},
		{"application/problem+json", "{}", "{}", ""},
		{"image/svg+xml", "<svg/>", "<svg/>", ""},
		{"image/png", "PNG", "", "image/png"},
		{"application/octet-stream", "plain", "plain", ""},
		{"application/octet-stream", "a\x00b", "", "application/octet-stream"},
		{"", "\xff\xfe", "", "application/octet-stream"},
		{"text/plain", "a\x00\x1b[31mb\r\nc", "a\uFFFD\uFFFD[31mb\nc", ""},
	} {
		m, _ := NewMessage(head(x.kind), x.body, same)
		_, body, _ := strings.Cut(m.Text, "\n\n")
		if body != x.text || m.BinaryType != x.binary || (m.BinarySize == int64(len(x.body))) != (x.binary != "") {
			t.Errorf("%s %q = %+v", x.kind, x.body, m)
		}
	}
	m, _ := NewMessage(head("text/plain"), strings.Repeat("ñ", MaxMessage), same)
	if !m.Cut || len(m.Text) > MaxMessage || len(m.Text) < MaxMessage-1 || !utf8.ValidString(m.Text) {
		t.Errorf("long body: cut %v, %d bytes", m.Cut, len(m.Text))
	}
	if again, _ := m.Clean(); again != m {
		t.Error("cleaning a cut message changed it")
	}
}

func TestLast(t *testing.T) {
	line := func(l Line) string {
		b, _ := json.Marshal(l)
		return string(b) + "\n"
	}
	out := line(Line{Start: &Start{}}) + line(Line{Progress: &Progress{Crawling, 3}}) + line(Line{Progress: &Progress{Passive, 9}})
	if p, _, ok := Last([]byte(out + `{"progress":{"phase":"act`)); !ok || p != (Progress{Passive, 9}) {
		t.Errorf("Last = %+v, %v", p, ok)
	}
	if p, _, ok := Last(nil); ok {
		t.Errorf("Last of nothing = %+v", p)
	}
}

func FuzzClean(f *testing.F) {
	f.Add("GET / HTTP/1.1\r\nCookie: a=b\r\n\r\nbody")
	f.Fuzz(func(t *testing.T, s string) {
		m, _ := Message{Text: s}.Clean()
		if len(m.Text) > MaxMessage || !utf8.ValidString(m.Text) || strings.ContainsAny(m.Text, "\x00\x1b\r") {
			t.Errorf("Clean(%q) = %q", s, m.Text)
		}
	})
}
