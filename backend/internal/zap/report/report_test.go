package report

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

func TestLocate(t *testing.T) {
	for raw, want := range map[string]Location{
		"http://localhost:8000":           {"http://localhost:8000/", scope.Host{Name: "localhost", Port: 8000}, "/", "/"},
		"https://App.example.com/a?b=c#d": {"https://App.example.com/a?b=c", scope.Host{Name: "app.example.com", Port: 443}, "/a", "/a"},
		"http://[::1]/x":                  {"http://[::1]/x", scope.Host{Name: "::1", Port: 80}, "/x", "/x"},
		"http://a.example/%2e%2e/etc":     {"http://a.example/%2e%2e/etc", scope.Host{Name: "a.example", Port: 80}, "/../etc", "/%2e%2e/etc"},
		// Attacks that a browser would write in another way.
		"http://a.example/?q=<b> \n\"":                      {"http://a.example/?q=<b>%20%0A\"", scope.Host{Name: "a.example", Port: 80}, "/", "/"},
		"http://a.example/s?q=" + strings.Repeat("a", 3000): {"http://a.example/s", scope.Host{Name: "a.example", Port: 80}, "/s", "/s"},
	} {
		got, ok := Locate(raw)
		if raw == "http://a.example/?q=<b> \n\"" {
			// net/url takes no control characters.
			if ok {
				t.Errorf("Locate(%q) = %+v", raw, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("Locate(%.60q) = %+v, %v", raw, got, ok)
		}
	}
	if got, ok := Locate("http://a.example/?q=<b> ñ"); !ok || got.Text != "http://a.example/?q=<b>%20%C3%B1" {
		t.Errorf("query = %+v, %v", got, ok)
	}
	for _, raw := range []string{
		"", "/a", "ftp://a.example/", "http://user:pw@a.example/", "http://a.example:0/", "http://a.example:x/", "javascript:alert(1)",
		"http:///a", "http://a.example/" + strings.Repeat("a", 3000), "http://a.example/%00", "http://a.example/%ff",
	} {
		if got, ok := Locate(raw); ok {
			t.Errorf("Locate(%.60q) = %+v", raw, got)
		}
	}
	a, _ := Locate("http://a.example/orders/1?x=1")
	b, _ := Locate("http://a.example/orders/22")
	if a.Page() != b.Page() || a.Page() != "a.example:80/orders/{id}" {
		t.Errorf("pages %q and %q", a.Page(), b.Page())
	}
}

func TestMessagesAreMasked(t *testing.T) {
	m, secrets := NewMessage("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nCookie: sid=s3cr3t-1; theme=dark; lonely-value\r\n"+
		"AUTHORIZATION: Bearer s3cr3t-2\r\nProxy-Authorization: s3cr3t-3\r\nX-Other: Cookie: no\r\nAuthorization: Digest user=a,\r\n  response=s3cr3t-4\r\n\r\n", "a=1")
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
	m, _ = NewMessage("HTTP/1.1 200 OK\r\nSet-Cookie: sid=s3cr3t; Path=/; HttpOnly\r\nset-cookie: other=s3cr3t\r\n\r\n", "")
	if want := "HTTP/1.1 200 OK\nSet-Cookie: sid=[masked]; Path=/; HttpOnly\nset-cookie: other=[masked]"; m.Text != want {
		t.Errorf("response = %q", m.Text)
	}
	// A job that does not mask changes nothing.
	if got, found := (Message{Text: "GET / HTTP/1.1\r\nCookie: sid=s3cr3t\r\n\r\nbody"}).Clean(); len(found) != 1 || strings.Contains(got.Text, "s3cr3t") || !strings.HasSuffix(got.Text, "\n\nbody") {
		t.Errorf("cleaned = %q", got.Text)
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
		m, _ := NewMessage(head(x.kind), x.body)
		_, body, _ := strings.Cut(m.Text, "\n\n")
		if body != x.text || m.BinaryType != x.binary || (m.BinarySize == int64(len(x.body))) != (x.binary != "") {
			t.Errorf("%s %q = %+v", x.kind, x.body, m)
		}
	}
	m, _ := NewMessage(head("text/plain"), strings.Repeat("ñ", MaxMessage))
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
	if p, ok := Last([]byte(out + `{"progress":{"phase":"act`)); !ok || p != (Progress{Passive, 9}) {
		t.Errorf("Last = %+v, %v", p, ok)
	}
	if p, ok := Last(nil); ok {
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

func FuzzLocate(f *testing.F) {
	f.Add("http://a.example/a?b=c")
	f.Fuzz(func(t *testing.T, s string) {
		l, ok := Locate(s)
		if !ok {
			return
		}
		if len(l.Text) > scope.MaxURLBytes || strings.ContainsAny(l.Text, " \n\x00#") || !utf8.ValidString(l.Text) {
			t.Errorf("Locate(%q) = %q", s, l.Text)
		}
		if again, ok := Locate(l.Text); !ok || again.Host != l.Host || again.Path != l.Path {
			t.Errorf("Locate(%q) = %+v, and again %+v", s, l, again)
		}
	})
}
