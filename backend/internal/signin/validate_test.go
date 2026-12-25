package signin

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

var (
	shop  = scope.Host{Name: "staging.example.com", Port: 443}
	api   = scope.Host{Name: "api.staging.example.com", Port: 443}
	login = scope.Host{Name: "login.example.com", Port: 443}
)

func target() Target {
	return Target{Start: shop, Secure: true, Scope: scope.Scope{Hosts: []scope.Host{shop, api}, Excluded: []string{"/private"}, SignIn: []scope.Host{login}}}
}

const seed = "JBSWY3DPEHPK3PXP"

// inputs has a valid test user of each method.
func inputs() map[Method]Input {
	in := func(m Method, s Settings, c Credentials) Input {
		return Input{Name: "Customer", Method: m, Settings: s, Credentials: c}
	}
	totp := &TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
	return map[Method]Input{
		MethodPage: in(MethodPage, Settings{Username: "test@example.com", TOTP: totp, Page: &Page{
			URL: "https://login.example.com/realms/shop?client_id=web#/login",
			Steps: []Step{
				{Action: ActionUsername, Selector: "#user"}, {Action: ActionEnter}, {Action: ActionWait, Seconds: 2}, {Action: ActionPassword, Selector: "#pass"},
				{Action: ActionValue, Selector: "//input[@name='tenant']"}, {Action: ActionCode, Selector: "#otp"}, {Action: ActionClick, Selector: "button"},
			},
		}}, Credentials{Password: "Page-Secret-1", TOTPSeed: seed, StepValues: []Secret{"Tenant-Secret-1"}}),
		MethodRequest: in(MethodRequest, Settings{Username: "test@example.com", TOTP: totp, Request: &Request{
			HTTPMethod: "POST", URL: "https://api.staging.example.com/login", OpenFirst: "https://staging.example.com/login", JSON: true,
			Body:  `{"email":"{{username}}","password":"{{password}}","otp":{{code}}}`,
			Token: &AnswerToken{Location: "$.data['access-token']", Header: "Authorization: Bearer {{token}}"},
		}}, Credentials{Password: "Request-Secret-1", TOTPSeed: seed}),
		MethodOAuth: in(MethodOAuth, Settings{Username: "test@example.com", OAuth: &OAuth{
			TokenURL: "https://login.example.com/token", PasswordGrant: true, ClientID: "shop", Scopes: " read  write ",
		}}, Credentials{Password: "OAuth-Secret-1", ClientSecret: "Client-Secret-1"}),
		MethodHTTP: in(MethodHTTP, Settings{Username: "test", HTTP: &HTTPAuth{Scheme: SchemeNTLM, Domain: "EXAMPLE"}}, Credentials{Password: "Http-Secret-1"}),
		MethodToken: in(MethodToken, Settings{Tokens: &Tokens{
			Items: []TokenItem{{Name: "Authorization"}, {Name: "sid", Cookie: true}}, Hosts: []scope.Host{shop},
		}}, Credentials{TokenValues: []Secret{"Bearer Header-Secret-1", "Cookie-Secret-1"}}),
		MethodCertificate: in(MethodCertificate, Settings{Certificate: &Certificate{Hosts: []scope.Host{shop, login}}}, Credentials{}),
		MethodScript: in(MethodScript, Settings{Username: "test@example.com", Script: &Script{FileName: `C:\logins\admin.zst`}, TOTP: totp},
			Credentials{Password: "Script-Secret-1", TOTPSeed: seed, Script: Secret(script(sendKeys("{{username}}"), sendKeys("{{password}}"), sendKeys("{{code}}")))}),
	}
}

func opened(m Method) *OpenedCertificate {
	if m != MethodCertificate {
		return nil
	}
	return &OpenedCertificate{PEM: "Certificate-Secret-1", Subject: "CN=test", Issuer: "CN=ca", NotAfter: time.Date(2028, 3, 12, 0, 0, 0, 0, time.UTC)}
}

func normalise(t *testing.T, m Method, in Input) Result {
	t.Helper()
	r, err := in.Normalise(target(), opened(m), nil)
	if err != nil {
		t.Fatalf("%s: %+v", m, err)
	}
	return r
}

// saved is a test user as it is after storing r.
func saved(r Result) *Saved {
	s := &Saved{Method: r.Method, Settings: r.Settings, Kinds: map[Kind]bool{}}
	for k := range r.Set {
		s.Kinds[k] = true
	}
	return s
}

// problems writes what is wrong as "field[index] reason".
func problems(err error) []string {
	var bad *InvalidError
	if !errors.As(err, &bad) {
		return []string{fmt.Sprint(err)}
	}
	var out []string
	for _, f := range bad.Fields {
		s := string(f.Field)
		if f.Index != nil {
			s += fmt.Sprintf("[%d]", *f.Index)
		}
		out = append(out, s+" "+string(f.Reason))
	}
	slices.Sort(out)
	return out
}

func TestNormaliseEachMethod(t *testing.T) {
	kinds := map[Method][]Kind{
		MethodPage: {KindPassword, KindStepValues, KindTOTPSeed}, MethodRequest: {KindPassword, KindTOTPSeed}, MethodOAuth: {KindClientSecret, KindPassword},
		MethodHTTP: {KindPassword}, MethodToken: {"cookie:sid", "header:authorization"}, MethodCertificate: {KindCertificate}, MethodScript: {KindPassword, KindScript, KindTOTPSeed},
	}
	for m, in := range inputs() {
		r := normalise(t, m, in)
		var got []Kind
		for k := range r.Set {
			got = append(got, k)
		}
		if slices.Sort(got); !slices.Equal(got, kinds[m]) || len(r.Keep) != 0 || r.Method != m || r.Name != "Customer" {
			t.Errorf("%s: %v, %+v", m, got, r)
		}
		// Settings are what Managers can read.
		b, err := json.Marshal(r.Settings)
		if err != nil || strings.Contains(string(b), "Secret-1") || strings.Contains(string(b), seed) {
			t.Errorf("%s: settings %s, %v", m, b, err)
		}
		// Saving it again as it is keeps everything.
		in.Credentials = Credentials{}
		again, err := in.Normalise(target(), nil, saved(r))
		if err != nil {
			t.Errorf("%s again: %v", m, problems(err))
			continue
		}
		if slices.Sort(again.Keep); !slices.Equal(again.Keep, kinds[m]) || len(again.Set) != 0 || !reflect.DeepEqual(again.Settings, r.Settings) {
			t.Errorf("%s again: %+v, want %+v", m, again, r)
		}
		// Without anything saved, they are all missing.
		if _, err := in.Normalise(target(), nil, nil); err == nil {
			t.Errorf("%s: saved without credentials", m)
		}
	}
	r := normalise(t, MethodOAuth, inputs()[MethodOAuth])
	if r.Settings.OAuth.Scopes != "read write" {
		t.Errorf("scopes = %q", r.Settings.OAuth.Scopes)
	}
	if s := normalise(t, MethodScript, inputs()[MethodScript]).Settings.Script; s.FileName != "admin.zst" || !slices.Equal(s.Marks, marks) || !slices.Equal(s.Hosts, []scope.Host{login}) {
		t.Errorf("script = %+v", s)
	}
}

func TestNormaliseRefuses(t *testing.T) {
	steps := func(n int) []Step { return slices.Repeat([]Step{{Action: ActionPassword, Selector: "#p"}}, n) }
	for _, tt := range []struct {
		name   string
		method Method
		edit   func(in *Input)
		want   []string
	}{
		{"no name", MethodHTTP, func(in *Input) { in.Name = " " }, []string{"name invalid"}},
		{"long name", MethodHTTP, func(in *Input) { in.Name = strings.Repeat("é", 65) }, []string{"name out_of_range"}},
		{"hidden character in the name", MethodHTTP, func(in *Input) { in.Name = "a\u202eb" }, []string{"name invalid"}},
		{"another method's settings", MethodHTTP, func(in *Input) { in.Settings.OAuth = &OAuth{} }, []string{"method invalid"}},
		{"no settings", MethodHTTP, func(in *Input) { in.Settings.HTTP = nil }, []string{"method invalid"}},
		{"unknown method", MethodCertificate, func(in *Input) { in.Method = "magic" }, []string{"method invalid"}},
		{"no user name or password", MethodHTTP, func(in *Input) { in.Settings.Username, in.Credentials.Password = " ", "" }, []string{"password required", "username required"}},
		{"password with a line break", MethodHTTP, func(in *Input) { in.Credentials.Password = "a\nb" }, []string{"password invalid"}},
		{"long password", MethodHTTP, func(in *Input) { in.Credentials.Password = Secret(strings.Repeat("a", 1025)) }, []string{"password out_of_range"}},
		{"domain without NTLM", MethodHTTP, func(in *Input) { in.Settings.HTTP.Scheme = SchemeBasic }, []string{"domain not_allowed"}},
		{"code in HTTP authentication", MethodHTTP, func(in *Input) {
			in.Settings.TOTP, in.Credentials.TOTPSeed = &TOTP{"SHA1", 6, 30}, seed
		}, []string{"totp not_allowed"}},
		{"credentials it does not use", MethodHTTP, func(in *Input) {
			in.Credentials.ClientSecret, in.Credentials.Script, in.Credentials.StepValues, in.Credentials.TokenValues = "x", "x", []Secret{"x"}, []Secret{"x"}
		}, []string{"client_secret not_allowed", "script not_allowed", "step_values not_allowed", "token_values not_allowed"}},

		{"page outside the target", MethodPage, func(in *Input) { in.Settings.Page.URL = "https://evil.example.com/" }, []string{"login_url out_of_scope"}},
		{"excluded page", MethodPage, func(in *Input) { in.Settings.Page.URL = "https://staging.example.com/private/in" }, []string{"login_url out_of_scope"}},
		{"another port", MethodPage, func(in *Input) { in.Settings.Page.URL = "https://login.example.com:8443/" }, []string{"login_url out_of_scope"}},
		{"not a web page", MethodPage, func(in *Input) { in.Settings.Page.URL = "javascript:alert(1)" }, []string{"login_url invalid"}},
		{"credentials in the address", MethodPage, func(in *Input) { in.Settings.Page.URL = "https://a:b@login.example.com/" }, []string{"login_url invalid"}},
		{"no page", MethodPage, func(in *Input) { in.Settings.Page.URL = "" }, []string{"login_url required"}},
		{"21 steps", MethodPage, func(in *Input) {
			in.Settings.Page.Steps, in.Settings.TOTP, in.Credentials.TOTPSeed, in.Credentials.StepValues = steps(21), nil, "", nil
		}, []string{"steps out_of_range"}},
		{"wrong steps", MethodPage, func(in *Input) {
			in.Settings.Page.Steps = append(in.Settings.Page.Steps, Step{Action: ActionClick}, Step{Action: ActionWait}, Step{Action: ActionWait, Seconds: 61}, Step{Action: "run"},
				Step{Action: ActionClick, Selector: strings.Repeat("a", 501)}, Step{Action: ActionClick, Selector: "a\x00"})
		}, []string{"steps[10] invalid", "steps[11] out_of_range", "steps[12] invalid", "steps[7] required", "steps[8] out_of_range", "steps[9] out_of_range"}},
		{"steps without the password", MethodPage, func(in *Input) {
			in.Settings.Page.Steps, in.Credentials.StepValues = []Step{{Action: ActionCode, Selector: "#c"}}, nil
		}, []string{"steps invalid"}},
		{"code without a step", MethodPage, func(in *Input) { in.Settings.Page.Steps, in.Credentials.StepValues = steps(1), nil }, []string{"steps code_missing"}},
		{"step without a seed", MethodPage, func(in *Input) { in.Settings.TOTP, in.Credentials.TOTPSeed = nil, "" }, []string{"totp totp_missing"}},
		{"seed without settings", MethodPage, func(in *Input) {
			in.Settings.TOTP, in.Settings.Page.Steps, in.Credentials.StepValues = nil, nil, nil
		}, []string{"totp_seed not_allowed"}},
		{"values for no step", MethodPage, func(in *Input) { in.Credentials.StepValues = []Secret{"a", "b"} }, []string{"step_values invalid"}},
		{"an empty value", MethodPage, func(in *Input) { in.Credentials.StepValues = []Secret{""} }, []string{"step_values[0] required"}},

		{"password written in the body", MethodRequest, func(in *Input) { in.Settings.Request.Body = `{"password":"x","otp":"{{code}}"}` }, []string{"request_body invalid", "username not_allowed"}},
		{"unknown mark", MethodRequest, func(in *Input) {
			in.Settings.Request.Body = `{"u":"{{username}}","p":"{{password}}","c":"{{code}}","x":"{{pass}}"}`
		}, []string{"request_body invalid"}},
		{"no body", MethodRequest, func(in *Input) { in.Settings.Request.Body = " " }, []string{"request_body required"}},
		{"mark as user name", MethodRequest, func(in *Input) { in.Settings.Username = "{{password}}" }, []string{"username invalid"}},
		{"refused script", MethodScript, func(in *Input) { in.Credentials.Script = Secret(script(`{"elementType":"ZestClientScreenshot"}`)) }, []string{"script[1] statement_not_allowed"}},
		{"not JSON", MethodRequest, func(in *Input) { in.Settings.Request.Body = `u={{username}}&p={{password}}&c={{code}}` }, []string{"request_body invalid"}},
		{"code without a mark", MethodRequest, func(in *Input) { in.Settings.Request.Body = `["{{username}}","{{password}}"]` }, []string{"request_body code_missing"}},
		{"request outside the target", MethodRequest, func(in *Input) {
			in.Settings.Request.URL, in.Settings.Request.OpenFirst = "https://evil.example.com/", "https://evil.example.com/"
		}, []string{"open_first out_of_scope", "request_url out_of_scope"}},
		{"token header", MethodRequest, func(in *Input) {
			in.Settings.Request.Token = &AnswerToken{Location: "$..*", Header: "Host: {{token}}"}
		}, []string{"token_header invalid", "token_location invalid"}},
		{"two lines in the token header", MethodRequest, func(in *Input) {
			in.Settings.Request.Token.Header = "X-A: {{token}}\r\nHost: evil.example.com"
		}, []string{"token_header invalid"}},

		{"client", MethodOAuth, func(in *Input) {
			in.Settings.OAuth.ClientID, in.Credentials.ClientSecret, in.Settings.OAuth.TokenURL = "", "", "/token"
		}, []string{"client_id required", "client_secret required", "token_url invalid"}},
		{"user of client credentials", MethodOAuth, func(in *Input) { in.Settings.OAuth.PasswordGrant = false }, []string{"password not_allowed", "username not_allowed"}},

		{"no tokens", MethodToken, func(in *Input) { in.Settings.Tokens.Items = nil }, []string{"tokens required"}},
		{"11 tokens", MethodToken, func(in *Input) { in.Settings.Tokens.Items = make([]TokenItem, 11) }, []string{"tokens out_of_range"}},
		{"wrong names", MethodToken, func(in *Input) {
			in.Settings.Tokens.Items = []TokenItem{{Name: "Host"}, {Name: "a b"}, {Name: ""}, {Name: "X-Key"}, {Name: "x-key"}}
			in.Credentials.TokenValues = slices.Repeat([]Secret{"v"}, 5)
		}, []string{"tokens[0] invalid", "tokens[1] invalid", "tokens[2] required", "tokens[4] duplicate"}},
		{"wrong values", MethodToken, func(in *Input) { in.Credentials.TokenValues = []Secret{"a\r\nHost: b", "a; b=c"} }, []string{"token_values[0] invalid", "token_values[1] invalid"}},
		{"one value missing", MethodToken, func(in *Input) { in.Credentials.TokenValues[1] = "" }, []string{"token_values[1] required"}},
		{"tokens for a sign-in host", MethodToken, func(in *Input) { in.Settings.Tokens.Hosts = []scope.Host{login} }, []string{"token_hosts[0] out_of_scope"}},
		{"tokens for nobody", MethodToken, func(in *Input) { in.Settings.Tokens.Hosts = nil }, []string{"token_hosts required"}},

		{"certificate for another host", MethodCertificate, func(in *Input) {
			in.Settings.Certificate.Hosts = []scope.Host{{Name: "evil.example.com", Port: 443}, shop, shop}
		}, []string{"certificate_hosts[0] out_of_scope", "certificate_hosts[2] duplicate"}},
		{"certificate without settings", MethodCertificate, func(in *Input) { in.Settings.Certificate = nil }, []string{"certificate not_allowed", "certificate required"}},

		{"check outside the scope", MethodHTTP, func(in *Input) { in.Settings.Check = &Check{URL: "https://login.example.com/me", Text: "a"} }, []string{"check_url out_of_scope"}},
		{"empty check", MethodHTTP, func(in *Input) { in.Settings.Check = &Check{} }, []string{"check_text required", "check_url required"}},
		{"long check", MethodHTTP, func(in *Input) {
			in.Settings.Check = &Check{URL: "https://staging.example.com/me", Text: strings.Repeat("a", 201)}
		}, []string{"check_text out_of_range"}},
	} {
		in := inputs()[tt.method]
		tt.edit(&in)
		_, err := in.Normalise(target(), opened(tt.method), nil)
		if got := problems(err); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Saved credentials are never sent to a place they were not typed for
// (SEC-44).
func TestCredentialsAskedAgain(t *testing.T) {
	again := func(fields ...string) []string {
		for i := range fields {
			fields[i] += " required_again"
		}
		return fields
	}
	for _, tt := range []struct {
		name   string
		method Method
		edit   func(in *Input, t *Target, s *Saved)
		want   []string
	}{
		{"login page", MethodPage, func(in *Input, _ *Target, _ *Saved) { in.Settings.Page.URL = "https://staging.example.com/login" }, again("password", "step_values", "totp_seed")},
		{"steps", MethodPage, func(in *Input, _ *Target, _ *Saved) { in.Settings.Page.Steps[0].Selector = "#search" }, again("password", "step_values", "totp_seed")},
		{"request", MethodRequest, func(in *Input, _ *Target, _ *Saved) { in.Settings.Request.URL = "https://staging.example.com/x" }, again("password", "totp_seed")},
		{"page to open first", MethodRequest, func(in *Input, _ *Target, _ *Saved) { in.Settings.Request.OpenFirst = "" }, again("password", "totp_seed")},
		{"body", MethodRequest, func(in *Input, _ *Target, _ *Saved) {
			in.Settings.Request.Body = `{"comment":"{{username}} {{password}} {{code}}"}`
		}, again("password", "totp_seed")},
		{"token header", MethodRequest, func(in *Input, _ *Target, _ *Saved) { in.Settings.Request.Token = nil }, again("password", "totp_seed")},
		{"token URL", MethodOAuth, func(in *Input, _ *Target, _ *Saved) { in.Settings.OAuth.TokenURL = "https://staging.example.com/t" }, again("client_secret", "password")},
		{"client authentication", MethodOAuth, func(in *Input, _ *Target, _ *Saved) { in.Settings.OAuth.BasicHeader = true }, again("client_secret", "password")},
		{"scheme", MethodHTTP, func(in *Input, _ *Target, _ *Saved) {
			in.Settings.HTTP.Scheme, in.Settings.HTTP.Domain = SchemeBasic, ""
		}, again("password")},
		{"the target starts on another host", MethodHTTP, func(_ *Input, t *Target, _ *Saved) { t.Start = api }, again("password")},
		{"the target is not https now", MethodHTTP, func(_ *Input, t *Target, _ *Saved) { t.Secure = false }, again("password")},
		{"the target is not https now, tokens", MethodToken, func(_ *Input, t *Target, _ *Saved) { t.Secure = false }, again("token_values[0]", "token_values[1]")},
		{"one more host for the tokens", MethodToken, func(in *Input, _ *Target, _ *Saved) { in.Settings.Tokens.Hosts = []scope.Host{shop, api} }, again("token_values[0]", "token_values[1]")},
		{"one more host for the certificate", MethodCertificate, func(in *Input, _ *Target, _ *Saved) {
			in.Settings.Certificate.Hosts = []scope.Host{shop, login, api}
		}, again("certificate")},
		{"a new script", MethodScript, func(in *Input, _ *Target, _ *Saved) {
			in.Credentials.Script = Secret(script(sendKeys("{{username}}{{password}}{{code}}")))
		}, again("password", "totp_seed")},
		{"method", MethodHTTP, func(in *Input, _ *Target, _ *Saved) {
			in.Method, in.Settings = MethodPage, Settings{Username: "test", Page: &Page{URL: "https://staging.example.com/"}}
		}, again("password")},
		{"another key", MethodPage, func(_ *Input, _ *Target, s *Saved) {
			for k := range s.Kinds {
				s.Kinds[k] = false
			}
		}, again("password", "step_values", "totp_seed")},
		{"the script's host is gone", MethodScript, func(_ *Input, t *Target, _ *Saved) { t.Scope.SignIn = nil }, []string{"script out_of_scope"}},

		// What does not change where they go keeps them.
		{"name, user name and check", MethodPage, func(in *Input, _ *Target, _ *Saved) {
			in.Name, in.Settings.Username, in.Settings.Check = "Other", "other", &Check{URL: "https://staging.example.com/", Text: "Hi"}
		}, nil},
		{"client ID and scopes", MethodOAuth, func(in *Input, _ *Target, _ *Saved) { in.Settings.OAuth.ClientID, in.Settings.OAuth.Scopes = "b", "" }, nil},
		{"one host less", MethodCertificate, func(in *Input, _ *Target, _ *Saved) { in.Settings.Certificate.Hosts = []scope.Host{login} }, nil},
	} {
		in, tg := inputs()[tt.method], target()
		s := saved(normalise(t, tt.method, in))
		in = inputs()[tt.method]
		in.Credentials = Credentials{}
		tt.edit(&in, &tg, s)
		_, err := in.Normalise(tg, nil, s)
		if tt.want == nil && err == nil {
			continue
		}
		if got := problems(err); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// What gets a token with a saved credential never sends it to more hosts than
// when that credential was typed (SEC-44).
func TestTokenGoesWhereTheCredentialsDid(t *testing.T) {
	added := scope.Host{Name: "added.example.com", Port: 443}
	for _, tt := range []struct {
		name   string
		method Method
		typed  Credentials
		moves  bool
	}{
		{"only the client secret", MethodOAuth, Credentials{ClientSecret: "other"}, false},
		{"only the password", MethodOAuth, Credentials{Password: "other"}, false},
		{"both", MethodOAuth, Credentials{ClientSecret: "other", Password: "other"}, true},
		{"only the password of a request", MethodRequest, Credentials{Password: "other"}, false},
		{"password and seed", MethodRequest, Credentials{Password: "other", TOTPSeed: seed}, true},
	} {
		s := saved(normalise(t, tt.method, inputs()[tt.method]))
		in, tg := inputs()[tt.method], target()
		in.Credentials = tt.typed
		tg.Scope.Hosts = append(slices.Clone(tg.Scope.Hosts), added)
		r, err := in.Normalise(tg, nil, s)
		if err != nil {
			t.Errorf("%s: %v", tt.name, problems(err))
			continue
		}
		var goes Destination
		if r.Settings.OAuth != nil {
			goes = r.Settings.OAuth.Goes
		} else {
			goes = r.Settings.Request.Goes
		}
		if slices.Contains(goes.Hosts, added) != tt.moves {
			t.Errorf("%s: goes to %v", tt.name, goes.Hosts)
		}
		// Without HTTPS, all of them are needed again.
		tg.Secure = false
		if _, err := in.Normalise(tg, nil, s); (err == nil) != tt.moves {
			t.Errorf("%s, without HTTPS: %v", tt.name, problems(err))
		}
	}
}

// The server may look only at the certificate.
func TestTokenWithASavedCertificate(t *testing.T) {
	cert := &Certificate{Hosts: []scope.Host{login}}
	in := inputs()[MethodOAuth]
	in.Settings.Certificate = cert
	r, err := in.Normalise(target(), opened(MethodCertificate), nil)
	if err != nil {
		t.Fatal(problems(err))
	}
	s, tg := saved(r), target()
	added := scope.Host{Name: "added.example.com", Port: 443}
	tg.Scope.Hosts = append(slices.Clone(tg.Scope.Hosts), added)
	for _, again := range []bool{false, true} {
		var c *OpenedCertificate
		if again {
			c = opened(MethodCertificate)
		}
		if r, err := in.Normalise(tg, c, s); err != nil || slices.Contains(r.Settings.OAuth.Goes.Hosts, added) != again {
			t.Errorf("certificate again %v: %+v, %v", again, r.Settings.OAuth, problems(err))
		}
	}
	tg.Secure = false
	if _, err := in.Normalise(tg, nil, s); !slices.Equal(problems(err), []string{"certificate required_again"}) {
		t.Errorf("without HTTPS: %v", problems(err))
	}
}

func TestTokenItems(t *testing.T) {
	in := inputs()[MethodToken]
	jwt := "Bearer e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893456000}`)) + ".c2ln"
	in.Credentials.TokenValues[0] = Secret(jwt)
	r := normalise(t, MethodToken, in)
	items := r.Settings.Tokens.Items
	if items[0].ExpiresAt == nil || !items[0].ExpiresAt.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) || items[1].ExpiresAt != nil {
		t.Fatalf("items = %+v", items)
	}
	// One renamed, one kept in another place: only the renamed one is asked.
	in = inputs()[MethodToken]
	in.Settings.Tokens.Items = []TokenItem{{Name: "SID", Cookie: true}, {Name: "AUTHORIZATION"}}
	in.Credentials = Credentials{TokenValues: []Secret{"New-Secret", ""}}
	again, err := in.Normalise(target(), nil, saved(r))
	if err != nil {
		t.Fatal(problems(err))
	}
	if !slices.Equal(again.Keep, []Kind{"header:authorization"}) || again.Set["cookie:SID"] != "New-Secret" || again.Settings.Tokens.Items[1].ExpiresAt == nil {
		t.Errorf("again = %+v", again)
	}
	for _, v := range []Secret{"a.b.c", "x", "e30.e30.", Secret("e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1e300}`)) + ".")} {
		if e := Expiry(v); e != nil {
			t.Errorf("a token without a date: %v", e)
		}
	}
}

func TestSeeds(t *testing.T) {
	std := TOTP{"SHA1", 6, 30}
	for raw, want := range map[string]TOTP{
		"jbsw y3dp-ehpk 3pxp":                  std,
		seed + "======":                        std,
		"otpauth://totp/Shop:a?secret=" + seed: std,
		"OTPAUTH://TOTP/a?secret=" + seed + "&algorithm=sha256&digits=8&period=60": {"SHA256", 8, 60},
	} {
		s, got, ok := parseSeed(Secret(raw), std)
		if !ok || s != seed || got != want {
			t.Errorf("%s: %q %+v %v", raw, s.Reveal(), got, ok)
		}
	}
	// Lengths that no encoder makes have the bytes that authenticator apps
	// read, as in web/src/features/testusers/totp.test.ts.
	odd, _, ok := parseSeed("JBSWY3DPEHPK3PXPJBSWY3", std)
	if raw, err := base32NoPad.DecodeString(odd.Reveal()); !ok || err != nil || hex.EncodeToString(raw) != "48656c6c6f21deadbeef48656c" {
		t.Errorf("odd length: %x %v %v", raw, ok, err)
	}
	for _, raw := range []string{
		"", "not base32!", "JBSW", "JBSWY3DPEHPK3PXPJBSWY1", strings.Repeat("A", 300), "otpauth://hotp/a?secret=" + seed + "&counter=1", "otpauth://totp/a", "otpauth://totp/a?secret=1",
		"otpauth://totp/a?secret=" + seed + "&digits=7", "otpauth://totp/a?secret=" + seed + "&period=x", "otpauth://totp/a?secret=" + seed + "&algorithm=md5", "https://example.com/?secret=" + seed,
	} {
		if _, _, ok := parseSeed(Secret(raw), std); ok {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestSecretsNeverPrint(t *testing.T) {
	s := struct {
		C Credentials
		P *Secret
	}{C: inputs()[MethodPage].Credentials, P: new(Secret("Page-Secret-1"))}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "secret", s.C.Password, "all", s)
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "secret", s.C.Password, "all", s)
	for _, out := range []string{string(b), log.String(), fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %d", s.C, s.C, s.C, s.C.Password, s.C.Password, s.C.Password, s.C.Password), fmt.Errorf("%w: %v", errors.New("x"), s.C.TOTPSeed).Error()} {
		if strings.Contains(out, "Secret-1") || strings.Contains(out, seed) || strings.Contains(out, "50616765") || !strings.Contains(out, hidden) {
			t.Errorf("printed: %s", out)
		}
	}
}
