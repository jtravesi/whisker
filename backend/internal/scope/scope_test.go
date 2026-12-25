package scope

import (
	"strings"
	"testing"
)

func TestParseHost(t *testing.T) {
	for in, want := range map[string]string{
		"staging.example.com":    "staging.example.com",
		" Staging.Example.COM. ": "staging.example.com",
		"build_1.internal":       "build_1.internal",
		"intranet":               "intranet",
		"xn--caf-dma.example":    "xn--caf-dma.example",
		"1.example":              "1.example",
		"10.20.4.15":             "10.20.4.15",
		"[2001:DB8::1]":          "2001:db8::1",
		"2001:db8:0:0::1":        "2001:db8::1",
		"::ffff:10.0.0.1":        "10.0.0.1",
	} {
		if h, err := ParseHost(in, 443); err != nil || h.Name != want || h.Port != 443 {
			t.Errorf("%q = %+v, %v; want %q", in, h, err, want)
		}
	}
	for _, in := range []string{
		"", ".", "a..b", "*.example.com", "-a.example", "a-.example", "a b.example", "café.example", "\u212Aiosk.example",
		"example.com:443", "https://example.com", "user@example.com", "example.com/x", "a%2eb", "a\x00b",
		"127.1", "2130706433", "0x7f.1", "0x7f000001", "0177.0.0.1", "10.0.0.256", "a.0x", "1.2.3.4.5",
		"fe80::1%eth0", "[10.0.0.1]", "[example.com]", "[::1", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "aa",
	} {
		if h, err := ParseHost(in, 443); err == nil {
			t.Errorf("%q accepted as %+v", in, h)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := ParseHost("example.com", port); err == nil {
			t.Errorf("port %d accepted", port)
		}
	}
}

func TestParsePath(t *testing.T) {
	for in, want := range map[string]string{
		"/": "/", "/admin": "/admin", " /admin/ ": "/admin", "/a%20b": "/a b", "/caf%C3%A9": "/café", "/Admin": "/Admin",
		"/a.b/..c": "/a.b/..c",
	} {
		if got, err := ParsePath(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "admin", "/..", "/a/../b", "/a/./b", "/%2e%2e/b", "/a%2Fb", "/a%2fb", `/a\b`, "/a%5Cb", "/a//b", "//a", "/a;b",
		"/a?b", "/a#b", "/a%3Fb", "/a%23b", "/a%20", "/100%25", "/%zz", "/%ff", "/a%00", "/a\nb", "/%252e%252e", "/a%252Fb", "/a\u200bb", "/" + strings.Repeat("a", MaxPathBytes),
	} {
		if got, err := ParsePath(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestParseURL(t *testing.T) {
	for in, want := range map[string]URL{
		"https://Staging.example.com":           {"https://staging.example.com/", Host{"staging.example.com", 443}, "/"},
		"HTTP://portal.example.com:8080/a%20b/": {"http://portal.example.com:8080/a%20b/", Host{"portal.example.com", 8080}, "/a b/"},
		"https://example.com:443/?q=1":          {"https://example.com/?q=1", Host{"example.com", 443}, "/"},
		"http://example.com:443/":               {"http://example.com:443/", Host{"example.com", 443}, "/"},
		"https://[2001:db8::1]:8443/x":          {"https://[2001:db8::1]:8443/x", Host{"2001:db8::1", 8443}, "/x"},
	} {
		if got, err := ParseURL(in); err != nil || got != want {
			t.Errorf("%q = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "example.com", "//example.com/", "ftp://example.com/", "javascript:alert(1)", "https:example.com", "https:///x",
		"https://user:pass@example.com/", "https://user@example.com/", "https://example.com/#a", "https://example.com/#",
		"https://example.com:0/", "https://example.com:/", "https://example.com:99999/", "https://127.1/", "https://example.com/a/../b",
		"https://example.com/a b", "https://example.com/shop/%252e%252e%252fadmin/%25", "https://example.com/é", "htp//staging.example", `https://example.com\@evil.example/`,
		"https://example.com/" + strings.Repeat("a", MaxURLBytes),
	} {
		if got, err := ParseURL(in); err == nil {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
}

func hosts(names ...string) []Host {
	out := make([]Host, 0, len(names))
	for _, n := range names {
		out = append(out, Host{n, 443})
	}
	return out
}

func TestAllows(t *testing.T) {
	s := Scope{Hosts: hosts("a.example"), Allowed: []string{"/shop", "/api"}, Excluded: []string{"/shop/Admin"}}
	for path, want := range map[string]bool{
		"/shop": true, "/shop/": true, "/shop/cart": true, "/api/v1": true,
		"/": false, "/shopping": false, "/Shop": false, "/other": false,
		"/shop/Admin": false, "/shop/admin/users": false, "/shop/ADMIN": false, "/shop/administrator": true,
	} {
		if got := s.Allows(Host{"a.example", 443}, path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	for _, h := range []Host{{"a.example", 80}, {"b.a.example", 443}, {"example", 443}} {
		if s.Allows(h, "/shop") {
			t.Errorf("%+v allowed", h)
		}
	}
	if (Scope{}).Allows(Host{"a.example", 443}, "/") {
		t.Error("the empty scope allows a request")
	}
	if !(Scope{Hosts: hosts("a.example")}).Allows(Host{"a.example", 443}, "/anything") {
		t.Error("without allowed paths, every path is allowed")
	}
}

func TestWidened(t *testing.T) {
	base := Scope{Hosts: hosts("a.example"), Allowed: []string{"/shop"}, Excluded: []string{"/shop/admin/users"}}
	with := func(change func(*Scope)) Scope {
		s := base
		change(&s)
		return s
	}
	cases := map[string]struct {
		from, to Scope
		want     []ChangeKind
	}{
		"same":                    {base, base, nil},
		"host added":              {base, with(func(s *Scope) { s.Hosts = hosts("a.example", "b.example") }), []ChangeKind{HostAdded}},
		"port changed":            {base, with(func(s *Scope) { s.Hosts = []Host{{"a.example", 8443}} }), []ChangeKind{HostAdded}},
		"host removed":            {with(func(s *Scope) { s.Hosts = hosts("a.example", "b.example") }), base, nil},
		"path added":              {base, with(func(s *Scope) { s.Allowed = []string{"/shop", "/api"} }), []ChangeKind{AllowedPathAdded}},
		"parent path":             {base, with(func(s *Scope) { s.Allowed = []string{"/"} }), []ChangeKind{AllowedPathAdded}},
		"path in other case":      {base, with(func(s *Scope) { s.Allowed = []string{"/Shop"} }), []ChangeKind{AllowedPathAdded}},
		"path below":              {base, with(func(s *Scope) { s.Allowed = []string{"/shop/cart"} }), nil},
		"last path removed":       {base, with(func(s *Scope) { s.Allowed = nil }), []ChangeKind{AllowedPathsRemoved}},
		"first path added":        {with(func(s *Scope) { s.Allowed = nil }), base, nil},
		"root path removed":       {with(func(s *Scope) { s.Allowed = []string{"/"} }), with(func(s *Scope) { s.Allowed = nil }), nil},
		"exclusion removed":       {base, with(func(s *Scope) { s.Excluded = nil }), []ChangeKind{ExcludedPathRemoved}},
		"exclusion made narrower": {base, with(func(s *Scope) { s.Excluded = []string{"/shop/admin/users/1"} }), []ChangeKind{ExcludedPathRemoved}},
		"exclusion made broader":  {base, with(func(s *Scope) { s.Excluded = []string{"/SHOP/admin"} }), nil},
		"sign-in host added":      {base, with(func(s *Scope) { s.SignIn = hosts("b.example") }), []ChangeKind{SignInHostAdded}},
		"sign-in host removed":    {with(func(s *Scope) { s.SignIn = hosts("b.example") }), base, nil},
		"sign-in port changed": {with(func(s *Scope) { s.SignIn = hosts("b.example") }),
			with(func(s *Scope) { s.SignIn = []Host{{"b.example", 8443}} }), []ChangeKind{SignInHostAdded}},
		"allowed host only to sign in": {with(func(s *Scope) { s.Hosts = hosts("a.example", "b.example") }),
			with(func(s *Scope) { s.SignIn = hosts("b.example") }), nil},
		"sign-in host allowed": {with(func(s *Scope) { s.SignIn = hosts("b.example") }),
			with(func(s *Scope) { s.Hosts = hosts("a.example", "b.example") }), []ChangeKind{HostAdded}},
		"exclusion added": {base, with(func(s *Scope) { s.Excluded = append([]string{"/shop/x"}, s.Excluded...) }), nil},
		"several": {base, Scope{Hosts: hosts("b.example")},
			[]ChangeKind{HostAdded, AllowedPathsRemoved, ExcludedPathRemoved}},
	}
	for name, c := range cases {
		got := c.from.Widened(c.to)
		ok := len(got) == len(c.want)
		for i := 0; ok && i < len(got); i++ {
			ok = got[i].Kind == c.want[i]
		}
		if !ok {
			t.Errorf("%s: %+v, want %v", name, got, c.want)
		}
	}
}

// SEC-06: nothing but signing in reaches these hosts.
func TestSignInHostsAreNotAllowed(t *testing.T) {
	s := Scope{Hosts: hosts("a.example"), SignIn: hosts("login.example")}
	if !s.Allows(Host{"a.example", 443}, "/") || s.Allows(Host{"login.example", 443}, "/") {
		t.Error("only the allowed host is")
	}
}

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"/admin/", "/%2e%2e", "/a%252f", "/é", "//"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePath(s)
		if err != nil {
			return
		}
		if p[0] != '/' || strings.Contains(p, "//") || strings.Contains(p+"/", "/../") || strings.ContainsAny(p, "\\\x00") {
			t.Fatalf("%q accepted as %q", s, p)
		}
		if again, err := ParsePath(p); err != nil || again != p {
			t.Fatalf("%q = %q, then %q, %v", s, p, again, err)
		}
	})
}

func FuzzParseURL(f *testing.F) {
	for _, s := range []string{"https://example.com/a?b", "http://[::1]:80", "https://a@b/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseURL(s)
		if err != nil {
			return
		}
		// What is stored is read again as the same URL.
		if again, err := ParseURL(u.Text); err != nil || again != u {
			t.Fatalf("%q = %+v, then %+v, %v", s, u, again, err)
		}
		if h, err := ParseHost(u.Host.Name, u.Host.Port); err != nil || h != u.Host {
			t.Fatalf("%q: host %+v, then %+v, %v", s, u.Host, h, err)
		}
	})
}

func TestPathTemplate(t *testing.T) {
	for path, want := range map[string]string{
		"/":                   "/",
		"/orders/1/lines/20/": "/orders/{id}/lines/{id}/",
		"/v1/orders/1a":       "/v1/orders/1a",
		"/f/3f8F0f0e-5a51-4a53-8a4e-0c0a0b0c0d0e.pdf": "/f/3f8F0f0e-5a51-4a53-8a4e-0c0a0b0c0d0e.pdf",
		"/f/3f8F0f0e-5a51-4a53-8a4e-0c0a0b0c0d0e":     "/f/{id}",
	} {
		if got := PathTemplate(path); got != want {
			t.Errorf("PathTemplate(%q) = %q, want %q", path, got, want)
		}
	}
}
