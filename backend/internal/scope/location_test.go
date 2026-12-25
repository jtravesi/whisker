package scope

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLocate(t *testing.T) {
	for raw, want := range map[string]Location{
		"http://localhost:8000":           {"http://localhost:8000/", Host{Name: "localhost", Port: 8000}, "/", "/"},
		"https://App.example.com/a?b=c#d": {"https://App.example.com/a?b=c", Host{Name: "app.example.com", Port: 443}, "/a", "/a"},
		"http://[::1]/x":                  {"http://[::1]/x", Host{Name: "::1", Port: 80}, "/x", "/x"},
		"http://a.example/%2e%2e/etc":     {"http://a.example/%2e%2e/etc", Host{Name: "a.example", Port: 80}, "/../etc", "/%2e%2e/etc"},
		// What whisker hid.
		"http://a.example/s/[hidden]/x?s=[hidden]":     {"http://a.example/s/[hidden]/x?s=[hidden]", Host{Name: "a.example", Port: 80}, "/s/[hidden]/x", "/s/[hidden]/x"},
		"http://a.example/s/%5Bhidden%5D/x?s=[hidden]": {"http://a.example/s/[hidden]/x?s=[hidden]", Host{Name: "a.example", Port: 80}, "/s/[hidden]/x", "/s/%5Bhidden%5D/x"},
		// Attacks that a browser would write in another way.
		"http://a.example/?q=<b> \n\"":                      {"http://a.example/?q=<b>%20%0A\"", Host{Name: "a.example", Port: 80}, "/", "/"},
		"http://a.example/s?q=" + strings.Repeat("a", 3000): {"http://a.example/s", Host{Name: "a.example", Port: 80}, "/s", "/s"},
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
	c, _ := Locate("https://a.example/orders/22")
	if len(a.PageID()) != 32 || a.PageID() != b.PageID() || a.PageID() == c.PageID() {
		t.Errorf("page IDs %q, %q and %q", a.PageID(), b.PageID(), c.PageID())
	}
}

func FuzzLocate(f *testing.F) {
	f.Add("http://a.example/a?b=c")
	f.Fuzz(func(t *testing.T, s string) {
		l, ok := Locate(s)
		if !ok {
			return
		}
		if len(l.Text) > MaxURLBytes || strings.ContainsAny(l.Text, " \n\x00#") || !utf8.ValidString(l.Text) {
			t.Errorf("Locate(%q) = %q", s, l.Text)
		}
		if again, ok := Locate(l.Text); !ok || again.Host != l.Host || again.Path != l.Path {
			t.Errorf("Locate(%q) = %+v, and again %+v", s, l, again)
		}
	})
}
