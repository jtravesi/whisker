package scope

import (
	"errors"
	"net/url"
	"path"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	web := Host{Name: "app.example.com", Port: 443}
	rules := Scope{Hosts: []Host{web}, Allowed: []string{"/app"}, Excluded: []string{"/app/logout"}}
	only := Scope{Hosts: []Host{web}, Excluded: []string{"/logout"}}
	for _, c := range []struct {
		scope Scope
		host  Host
		path  string
		want  error
	}{
		{rules, web, "/app", nil},
		{rules, web, "/app/", nil},
		{rules, web, "/app/a%20b/%C3%B1", nil},
		{rules, web, "/app/a/../b", nil},
		{rules, Host{Name: "app.example.com", Port: 80}, "/app", ErrHostNotAllowed},
		{rules, Host{Name: "www.app.example.com", Port: 443}, "/app", ErrHostNotAllowed},
		{rules, web, "/", ErrPathNotAllowed},
		{rules, web, "/application", ErrPathNotAllowed},
		{rules, web, "/APP", ErrPathNotAllowed},
		{rules, web, "/app/LogOut/now", ErrPathNotAllowed},
		{rules, web, "/app/%6Cogout", ErrPathNotAllowed},
		{rules, web, "/app/../admin", ErrPathNotAllowed},
		{rules, web, "/app/%2e%2e/admin", ErrPathNotAllowed},
		{rules, web, "/app/./logout", ErrPathNotAllowed},
		{rules, web, "/other/../app", ErrPathNotAllowed},
		{rules, web, "/app/logout/../a", ErrPathNotAllowed},
		{rules, web, "/app/..%2fadmin", ErrPathAmbiguous},
		{rules, web, "/app/%252e%252e/admin", ErrPathAmbiguous},
		{rules, web, "/app/..;/admin", ErrPathAmbiguous},
		{rules, web, "/app/logout;a=b", ErrPathAmbiguous},
		{rules, web, "/app//logout", ErrPathAmbiguous},
		{rules, web, "/app/a%5c..%5clogout", ErrPathAmbiguous},
		{rules, web, "/app/logout%00", ErrPathAmbiguous},
		{rules, web, "/app/logout%3Fa", ErrPathAmbiguous},
		{rules, web, "/app/logout.", ErrPathAmbiguous},
		{rules, web, "/app/logout%20", ErrPathAmbiguous},
		{rules, web, "/app/%c0%afx", ErrPathAmbiguous},
		{rules, web, "*", ErrPathAmbiguous},
		{rules, web, "", ErrPathAmbiguous},
		{only, web, "/anything", nil},
		{only, web, "/logout", ErrPathNotAllowed},
		{only, web, "/a;b", ErrPathAmbiguous},
		// Without rules about paths, every one is part of the test.
		{Scope{Hosts: []Host{web}}, web, "/a/..%2f..;//%00", nil},
		{Scope{Hosts: []Host{web}, Allowed: []string{"/"}}, web, "/..%2f", nil},
		{Scope{}, web, "/", ErrHostNotAllowed},
	} {
		if err := c.scope.Check(c.host, c.path); !errors.Is(err, c.want) {
			t.Errorf("%v %q = %v, want %v", c.host, c.path, err, c.want)
		}
	}
}

// FuzzCheck reads each path that gets through as different servers do. None
// may end outside what the rules allow.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		"/app", "/app/../admin", "/app/%2e%2e%2fadmin", "/app/%252e./x", "/app//logout", `/app\..\admin`, "/app/..;a/admin",
		"/app/logout%20", "/app/LOGOUT", "/app/x%3f/../../admin", "/app/%c0%ae%c0%ae/admin", "/app/.../logout./", "/app/./logout",
	} {
		f.Add(s)
	}
	h := Host{Name: "a.example", Port: 80}
	s := Scope{Hosts: []Host{h}, Allowed: []string{"/app"}, Excluded: []string{"/app/logout"}}
	same := func(p string) string { return p }
	unescape := func(p string) string {
		if d, err := url.PathUnescape(p); err == nil {
			return d
		}
		return p
	}
	params := func(p string) string {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			segs[i], _, _ = strings.Cut(seg, ";")
		}
		return strings.Join(segs, "/")
	}
	windows := func(p string) string {
		segs := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
		for i, seg := range segs {
			if seg != "." && seg != ".." {
				segs[i] = strings.TrimRight(seg, ". ")
			}
		}
		return strings.Join(segs, "/")
	}
	query := func(p string) string { p, _, _ = strings.Cut(p, "?"); return p }
	f.Fuzz(func(t *testing.T, sent string) {
		if s.Check(h, sent) != nil {
			return
		}
		for _, before := range []func(string) string{same, params} {
			for _, second := range []func(string) string{same, unescape} {
				for _, after := range []func(string) string{same, params, windows, query} {
					for _, clean := range []func(string) string{same, path.Clean} {
						got := strings.ToLower(clean(after(second(unescape(before(sent))))))
						if !covers("/app", got) || covers("/app/logout", got) {
							t.Fatalf("%q gets through, and a server can read it as %q", sent, got)
						}
					}
				}
			}
		}
	})
}
