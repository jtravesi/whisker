package signin

import (
	"encoding/base32"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Those of RFC 6238, appendix B.
func TestCodes(t *testing.T) {
	seeds := map[string]string{
		"SHA1":   "12345678901234567890",
		"SHA256": "12345678901234567890123456789012",
		"SHA512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	for _, c := range []struct {
		algorithm string
		at        int64
		want      string
	}{
		{"SHA1", 59, "94287082"}, {"SHA256", 59, "46119246"}, {"SHA512", 59, "90693936"},
		{"SHA1", 1111111109, "07081804"}, {"SHA256", 1234567890, "91819424"}, {"SHA512", 20000000000, "47863826"},
	} {
		totp := TOTP{Algorithm: c.algorithm, Digits: 8, Period: 30}
		n := totp.Counter(time.Unix(c.at, 0))
		got, err := totp.Code(Secret(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(seeds[c.algorithm]))), n)
		if err != nil || got.Reveal() != c.want {
			t.Errorf("%s at %d: %s, %v", c.algorithm, c.at, got.Reveal(), err)
		}
		if end := totp.Ends(n).Unix(); end <= c.at || end > c.at+30 {
			t.Errorf("it ends at %d", end)
		}
	}
	if _, err := (TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}).Code("not base32!", 1); err == nil {
		t.Error("a seed that is not one")
	}
}

func TestFillReadsTheTextOnce(t *testing.T) {
	values := map[string]string{"username": "{{password}}", "password": "secret"}
	got := Fill("{{username}}:{{password}}:{{other}}", func(m string) (string, bool) { v, ok := values[m]; return v, ok })
	if got != "{{password}}:secret:{{other}}" {
		t.Error(got)
	}
}

func TestTokenGoesWhereItWasTypedFor(t *testing.T) {
	app, api := scope.Host{Name: "app.example.com", Port: 443}, scope.Host{Name: "api.example.com", Port: 443}
	target := func(secure bool, hosts ...scope.Host) Target {
		return Target{Start: hosts[0], Secure: secure, Scope: scope.Scope{Hosts: hosts}}
	}
	in := Input{Name: "a", Method: MethodOAuth, Settings: Settings{OAuth: &OAuth{TokenURL: "https://app.example.com/token", ClientID: "c"}}, Credentials: Credentials{ClientSecret: "s"}}
	first, err := in.Normalise(target(true, app), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	saved := &Saved{Method: MethodOAuth, Settings: first.Settings, Kinds: map[Kind]bool{KindClientSecret: true}}
	if first.Settings.Outdated(target(true, app, api)) {
		t.Error("a new host is not a reason to type it again")
	}
	in.Credentials.ClientSecret = ""
	kept, err := in.Normalise(target(true, app, api), nil, saved)
	if err != nil || len(kept.Settings.OAuth.Goes.Hosts) != 1 || kept.Settings.OAuth.Goes.Hosts[0] != app {
		t.Errorf("the saved one goes to %v, %v", kept.Settings.OAuth, err)
	}
	in.Credentials.ClientSecret = "s"
	if typed, err := in.Normalise(target(true, app, api), nil, saved); err != nil || len(typed.Settings.OAuth.Goes.Hosts) != 2 {
		t.Errorf("typed again, it goes to %v, %v", typed.Settings.OAuth, err)
	}
	in.Credentials.ClientSecret = ""
	for name, tg := range map[string]Target{"without https": target(false, app), "with other hosts": target(true, api)} {
		if !first.Settings.Outdated(tg) {
			t.Errorf("%s: not outdated", name)
		}
		if name == "without https" {
			if _, err := in.Normalise(tg, nil, saved); err == nil {
				t.Errorf("%s: the saved one was kept", name)
			}
		}
	}
}

func TestOutdated(t *testing.T) {
	app, sso := scope.Host{Name: "app.example.com", Port: 443}, scope.Host{Name: "sso.example.com", Port: 443}
	now := Target{Start: app, Secure: true, Scope: scope.Scope{Hosts: []scope.Host{app}, SignIn: []scope.Host{sso}, Excluded: []string{"/private"}}}
	gone := Target{Start: app, Secure: true, Scope: scope.Scope{Hosts: []scope.Host{app}}}
	plain := Target{Start: scope.Host{Name: "app.example.com", Port: 80}, Scope: scope.Scope{Hosts: []scope.Host{app, {Name: "app.example.com", Port: 80}}}}
	for name, c := range map[string]struct {
		s    Settings
		t    Target
		want bool
	}{
		"page":                         {Settings{Page: &Page{URL: "https://sso.example.com/login#a"}}, now, false},
		"page of a host that is gone":  {Settings{Page: &Page{URL: "https://sso.example.com/login"}}, gone, true},
		"check in an excluded path":    {Settings{Check: &Check{URL: "https://app.example.com/private/a"}}, now, true},
		"HTTP auth":                    {Settings{HTTP: &HTTPAuth{Host: app, Secure: true}}, now, false},
		"HTTP auth, another start":     {Settings{HTTP: &HTTPAuth{Host: app, Secure: true}}, plain, true},
		"token, no longer https":       {Settings{Tokens: &Tokens{Hosts: []scope.Host{app}, Secure: true}}, plain, true},
		"certificate of a sign-in one": {Settings{Certificate: &Certificate{Hosts: []scope.Host{sso}}}, now, false},
		"certificate, it is gone":      {Settings{Certificate: &Certificate{Hosts: []scope.Host{sso}}}, gone, true},
		"script":                       {Settings{Script: &Script{Hosts: []scope.Host{sso}}}, gone, true},
		"saved before there were any":  {Settings{OAuth: &OAuth{TokenURL: "https://app.example.com/t"}}, now, true},
	} {
		if got := c.s.Outdated(c.t); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
