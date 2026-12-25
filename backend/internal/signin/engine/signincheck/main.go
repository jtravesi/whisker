// Command signincheck has the parts of `make check-signin`, which signs in to
// the application of tests/targets/shop in every way, with the real image
// (Firefox included) and the real scope-gateway.
//
//	signincheck prepare <dir>       writes what docker-proxy would, and each job
//	signincheck open <dir> <case>   opens the access of a job, with its credentials
//	signincheck close <case>        closes it, and writes what happened in it
//	signincheck verify <dir>        compares the results with what they should be
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"image/png"
	"math/big"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

// What the application accepts (tests/targets/shop). None of it is secret.
const (
	password     = `Cor&rect "h0rse" +1%` //nolint:gosec // G101: see above
	clientSecret = "s3cret/of+the=client"
	apiKey       = "key-4f9a0c7be1" //nolint:gosec // G101: see above
	seed         = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	otherSeed    = "KRSXG5DSNFXGOIDUNBUXGIDBEBZWKZLE"
	onceCookie   = "once-4b1f77"
	mistake      = "not the password 1"
)

const app = "http://localhost:8000"

// test is a sign-in and how it should end.
type test struct {
	name string
	in   signin.Input
	// start is the path of the start URL, or all of it.
	start  string
	signIn []scope.Host
	cert   string

	status engine.Status
	reason engine.Reason
	step   engine.Step
	// detail and proof have to be in the result.
	detail, proof string
	// picture: there is one of the last page, which is the one of the result.
	picture bool
	// attempts is how many the application should have seen.
	attempts int
	// ends is the longest that the session can last, when it says it.
	ends time.Duration
}

var sso = scope.Host{Name: "localhost", Port: 8001}

func page(path string, steps ...signin.Step) signin.Settings {
	return signin.Settings{Page: &signin.Page{URL: app + path, Steps: steps}}
}

func api(body string) signin.Settings {
	return signin.Settings{
		Request: &signin.Request{
			HTTPMethod: "POST", URL: app + "/api/login", JSON: true, Body: body,
			Token: &signin.AnswerToken{Location: "$.data.token", Header: "Authorization: Bearer {{token}}"},
		},
		Check: &signin.Check{URL: app + "/api/me", Text: `"user":`},
	}
}

func oauth(basic, grant bool) signin.Settings {
	return signin.Settings{
		OAuth: &signin.OAuth{TokenURL: app + "/oauth/token", ClientID: "oauth client", BasicHeader: basic, PasswordGrant: grant},
		Check: &signin.Check{URL: app + "/api/me", Text: "sign in first", SignedOut: true},
	}
}

func httpAuth(s signin.Scheme, domain string) signin.Settings {
	return signin.Settings{HTTP: &signin.HTTPAuth{Scheme: s, Domain: domain}}
}

func withCode(s signin.Settings) signin.Settings {
	s.TOTP = &signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}
	return s
}

var staff = []signin.Step{
	{Action: signin.ActionClick, Selector: "//div[text()='Staff only']"},
	{Action: signin.ActionUsername, Selector: "#who"}, {Action: signin.ActionPassword, Selector: "#secret"},
	{Action: signin.ActionValue, Selector: "#shop"}, {Action: signin.ActionClick, Selector: "#go"},
}

// recorded is what ZAP's browser extension writes.
const recorded = `{"zestVersion":"0.8","title":"r","type":"StandAlone","parameters":{"tokenStart":"{{","tokenEnd":"}}","tokens":{},"elementType":"ZestVariables"},
"statements":[
{"windowHandle":"w","browserType":"firefox","url":"http://localhost:8000/login","headless":true,"index":1,"enabled":true,"elementType":"ZestClientLaunch"},
{"value":"{{username}}","windowHandle":"w","type":"name","element":"email","waitForMsec":5000,"index":2,"enabled":true,"elementType":"ZestClientElementSendKeys"},
{"value":"{{password}}","windowHandle":"w","type":"cssSelector","element":"input[type=password]","waitForMsec":5000,"index":3,"enabled":true,"elementType":"ZestClientElementSendKeys"},
{"windowHandle":"w","type":"xpath","element":"//button","waitForMsec":5000,"index":4,"enabled":true,"elementType":"ZestClientElementClick"},
{"value":"{{code}}","windowHandle":"w","type":"name","element":"otp","waitForMsec":5000,"index":5,"enabled":true,"elementType":"ZestClientElementSendKeys"},
{"windowHandle":"w","type":"name","element":"otp","waitForMsec":5000,"index":6,"enabled":true,"elementType":"ZestClientElementSubmit"}
],"authentication":[],"index":0,"enabled":true,"elementType":"ZestScript"}`

// framed has the form inside a frame.
const framed = `{"zestVersion":"0.8","title":"f","type":"StandAlone","parameters":{"tokenStart":"{{","tokenEnd":"}}","tokens":{},"elementType":"ZestVariables"},
"statements":[
{"windowHandle":"w","browserType":"firefox","url":"http://localhost:8000/framed","headless":true,"index":1,"enabled":true,"elementType":"ZestClientLaunch"},
{"windowHandle":"w","frameIndex":0,"frameName":"","parent":false,"index":2,"enabled":true,"elementType":"ZestClientSwitchToFrame"},
{"value":"{{username}}","windowHandle":"w","type":"name","element":"email","waitForMsec":5000,"index":3,"enabled":true,"elementType":"ZestClientElementSendKeys"},
{"value":"{{password}}","windowHandle":"w","type":"name","element":"password","waitForMsec":5000,"index":4,"enabled":true,"elementType":"ZestClientElementSendKeys"},
{"windowHandle":"w","type":"xpath","element":"//button","waitForMsec":5000,"index":5,"enabled":true,"elementType":"ZestClientElementClick"}
],"authentication":[],"index":0,"enabled":true,"elementType":"ZestScript"}`

func tests() []test {
	browser := func(name string, s signin.Settings, c signin.Credentials) signin.Input {
		s.Username = name
		if c.Password == "" {
			c.Password = password
		}
		return signin.Input{Method: signin.MethodPage, Settings: s, Credentials: c}
	}
	as := func(m signin.Method, user string, s signin.Settings, c signin.Credentials) signin.Input {
		s.Username = user
		return signin.Input{Method: m, Settings: s, Credentials: c}
	}
	right, bad := signin.Credentials{Password: password}, signin.Credentials{Password: mistake}
	return []test{
		{name: "form", in: browser("form", page("/login"), right), status: engine.Passed, proof: "/account", attempts: 1},
		{name: "form-code", in: browser("code-form", withCode(page("/login")), signin.Credentials{TOTPSeed: seed}), status: engine.Passed, proof: "Sign out", attempts: 1},
		{name: "form-wrong", in: browser("form-wrong", page("/login"), bad), status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepCheck,
			detail: "Invalid user name or password", picture: true, attempts: 1},
		{name: "code-wrong", in: browser("code-wrong", withCode(page("/login")), signin.Credentials{TOTPSeed: otherSeed}), status: engine.Failed, reason: engine.ReasonCode,
			step: engine.StepCode, detail: "not valid", picture: true, attempts: 1},
		{name: "code-masked", in: browser("code-masked", withCode(page("/login")), signin.Credentials{TOTPSeed: seed}), status: engine.Passed, proof: "Sign out", attempts: 1},
		{name: "code-auto", in: browser("code-auto", withCode(page("/login")), signin.Credentials{TOTPSeed: otherSeed}), status: engine.Failed, reason: engine.ReasonCode,
			step: engine.StepCode, detail: "not valid", picture: true, attempts: 1},
		{name: "memory", start: "/memory", in: browser("memory", page("/memory",
			signin.Step{Action: signin.ActionUsername, Selector: "#user"}, signin.Step{Action: signin.ActionPassword, Selector: "#pass"},
			signin.Step{Action: signin.ActionClick, Selector: "#go"}, signin.Step{Action: signin.ActionClick, Selector: "#close"}), right),
			status: engine.Passed, proof: "Authorization", attempts: 1},
		{name: "nested", in: browser("nested", page("/nested"), bad), status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepCheck, attempts: 1},
		{name: "late", start: "/late", in: browser("late", page("/late"), right), status: engine.Passed, proof: "/api/me", attempts: 1},
		{name: "two-pages", in: browser("two@example.com", page("/two"), right), status: engine.Passed, proof: "/account", attempts: 1},
		{name: "spa", in: browser("spa", page("/spa"), right), status: engine.Passed, proof: "Authorization", attempts: 1, ends: 8 * time.Hour},
		{name: "spa-wrong", in: browser("spa-wrong", page("/spa"), bad), status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepCheck,
			detail: "Invalid email or password", picture: true, attempts: 1},
		{name: "sso", in: browser("sso", page("/sso"), right), signIn: []scope.Host{sso}, status: engine.Passed, proof: "/account", attempts: 1},
		{name: "sso-out", in: browser("sso-out", page("/sso"), right), status: engine.Failed, reason: engine.ReasonHost, step: engine.StepOpen, picture: true},
		{name: "captcha", in: browser("captcha", page("/captcha"), right), status: engine.Failed, reason: engine.ReasonPerson, step: engine.StepCheck, picture: true},
		{name: "sms", in: browser("sms", page("/sms"), right), status: engine.Failed, reason: engine.ReasonPerson, step: engine.StepCode, detail: "by SMS", picture: true},
		{name: "quiet", in: browser("quiet", page("/quiet"), right), status: engine.NotConfirmed, reason: engine.ReasonSame, step: engine.StepCheck, picture: true, attempts: 1},
		{name: "steps", in: browser("steps", page("/odd", staff...), signin.Credentials{StepValues: []signin.Secret{"shop number 7"}}), status: engine.Passed, proof: "/account", attempts: 1},
		{name: "steps-missing", in: browser("steps-missing", page("/login", signin.Step{Action: signin.ActionPassword, Selector: "#nothing"}), right),
			status: engine.Failed, reason: engine.ReasonField, step: engine.StepActions, picture: true},
		{name: "not-found", in: browser("not-found", page("/nothing-here"), right), status: engine.Failed, reason: engine.ReasonPage, step: engine.StepOpen, detail: "404", picture: true},
		{name: "https", start: "https://localhost:8443/", in: browser("https", signin.Settings{Page: &signin.Page{URL: "https://localhost:8443/login"}}, right),
			status: engine.Passed, proof: "/account", attempts: 1},
		{name: "frame", in: browser("frame", page("/framed"), right), status: engine.Passed, proof: "/account", attempts: 1},
		// The page shows the password: no picture then.
		{name: "echo", in: browser("echo", page("/echo"), bad), status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepCheck, attempts: 1},
		{name: "file", in: browser("file", page("/echo", signin.Step{Action: signin.ActionPassword, Selector: "#file"}), right),
			status: engine.Failed, reason: engine.ReasonField, step: engine.StepActions, picture: true},
		{name: "script", in: signin.Input{Method: signin.MethodScript, Settings: withCode(signin.Settings{Username: "code-script", Script: &signin.Script{FileName: "a.zst"}}),
			Credentials: signin.Credentials{Password: password, TOTPSeed: seed, Script: recorded}}, status: engine.Passed, proof: "/account", attempts: 1},

		{name: "script-frame", in: signin.Input{Method: signin.MethodScript, Settings: signin.Settings{Username: "script-frame", Script: &signin.Script{FileName: "f.zst"}},
			Credentials: signin.Credentials{Password: password, Script: framed}}, status: engine.Passed, proof: "/account", attempts: 1},

		{name: "request", in: as(signin.MethodRequest, "code-request", withCode(api(`{"user":"{{username}}","password":"{{password}}","code":"{{code}}"}`)),
			signin.Credentials{Password: password, TOTPSeed: seed}), status: engine.Passed, proof: "/api/me", attempts: 1},
		{name: "request-form", in: as(signin.MethodRequest, "request-form", signin.Settings{Request: &signin.Request{
			HTTPMethod: "POST", URL: app + "/login", OpenFirst: app + "/login", Body: "email={{username}}&password={{password}}"}}, right),
			status: engine.Passed, proof: "/account", attempts: 1},
		{name: "request-gate", in: as(signin.MethodRequest, "request-gate", signin.Settings{Request: &signin.Request{
			HTTPMethod: "POST", URL: app + "/login", OpenFirst: app + "/gate", Body: "email={{username}}&password={{password}}"}}, right),
			status: engine.Passed, proof: "/account", attempts: 1},
		{name: "request-wrong", in: as(signin.MethodRequest, "request-wrong", api(`{"user":"{{username}}","password":"{{password}}"}`), bad),
			status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepSend, detail: "Invalid email or password", attempts: 1},
		{name: "oauth", in: as(signin.MethodOAuth, "", oauth(true, false), signin.Credentials{ClientSecret: clientSecret}), status: engine.Passed, proof: "/api/me"},
		{name: "oauth-wrong", in: as(signin.MethodOAuth, "oauth-wrong", oauth(false, true), signin.Credentials{ClientSecret: clientSecret, Password: mistake}),
			status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepSend, detail: "Wrong user or password", attempts: 1},
		{name: "basic", start: "/basic/", in: as(signin.MethodHTTP, "basic", httpAuth(signin.SchemeBasic, ""), right), status: engine.Passed, proof: "401"},
		{name: "digest", start: "/digest/", in: as(signin.MethodHTTP, "digest", httpAuth(signin.SchemeDigest, ""), right), status: engine.Passed, proof: "401"},
		{name: "ntlm", start: "/ntlm/", in: as(signin.MethodHTTP, "ntlm", httpAuth(signin.SchemeNTLM, "SHOP"), right), status: engine.Passed, proof: "401", attempts: 1},
		{name: "ntlm-wrong", start: "/ntlm/", in: as(signin.MethodHTTP, "ntlm-wrong", httpAuth(signin.SchemeNTLM, "SHOP"), bad),
			status: engine.Failed, reason: engine.ReasonCredentials, step: engine.StepSend, attempts: 1},
		{name: "key", start: "/key/", in: as(signin.MethodToken, "", signin.Settings{Tokens: &signin.Tokens{
			Items: []signin.TokenItem{{Name: "X-Api-Key"}}, Hosts: []scope.Host{{Name: "localhost", Port: 8000}}}},
			signin.Credentials{TokenValues: []signin.Secret{apiKey}}), status: engine.Passed, proof: "401"},
		{name: "once", start: "/once/", in: as(signin.MethodToken, "", signin.Settings{Tokens: &signin.Tokens{
			Items: []signin.TokenItem{{Name: "once", Cookie: true}}, Hosts: []scope.Host{{Name: "localhost", Port: 8000}}}},
			signin.Credentials{TokenValues: []signin.Secret{onceCookie}}), status: engine.Passed, proof: "401"},
		{name: "certificate", start: "https://localhost:8444/", cert: "customer", in: signin.Input{Method: signin.MethodCertificate}, status: engine.Passed, proof: "8444"},
		{name: "certificate-wrong", start: "https://localhost:8444/", cert: "stranger", in: signin.Input{Method: signin.MethodCertificate},
			status: engine.Failed, reason: engine.ReasonCertificate, step: engine.StepSend},
	}
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var err error
	switch args := os.Args[1:]; {
	case len(args) == 2 && args[0] == "prepare":
		err = prepare(args[1])
	case len(args) == 3 && args[0] == "open":
		err = open(ctx, args[1], args[2])
	case len(args) == 2 && args[0] == "close":
		err = end(ctx, args[1])
	case len(args) == 2 && args[0] == "verify":
		err = verify(args[1])
	default:
		err = errors.New("usage: signincheck prepare DIR | open DIR CASE | close CASE | verify DIR")
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "signincheck:", err)
		os.Exit(1)
	}
}

func find(name string) (int, test, error) {
	all := tests()
	i := slices.IndexFunc(all, func(t test) bool { return t.name == name })
	if i < 0 {
		return 0, test{}, fmt.Errorf("no case %q", name)
	}
	return i, all[i], nil
}

func access(i int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("00000000-0000-4000-8000-%012d", i))
}

func (t test) startURL() string {
	switch {
	case t.start == "":
		return app + "/"
	case strings.HasPrefix(t.start, "/"):
		return app + t.start
	}
	return t.start
}

// job does what the worker will: from what a person writes to what the job
// and the gateway get.
func (t test) job(dir string) (engine.Config, gateway.Scan, error) {
	start, err := scope.ParseURL(t.startURL())
	if err != nil {
		return engine.Config{}, gateway.Scan{}, err
	}
	sc := scope.Scope{Hosts: []scope.Host{start.Host}, SignIn: t.signIn}
	target := signin.Target{Start: start.Host, Secure: strings.HasPrefix(start.Text, "https:"), Scope: sc}
	in := t.in
	in.Name = t.name
	var cert *signin.OpenedCertificate
	if t.cert != "" {
		b, err := os.ReadFile(filepath.Join(dir, t.cert+".pem")) //nolint:gosec // the check's own directory
		if err != nil {
			return engine.Config{}, gateway.Scan{}, err
		}
		cert = &signin.OpenedCertificate{PEM: signin.Secret(b), Subject: t.cert, Issuer: t.cert, NotAfter: time.Now().Add(time.Hour)}
		in.Settings.Certificate = &signin.Certificate{Hosts: sc.Hosts}
	}
	r, err := in.Normalise(target, cert, nil)
	if err != nil {
		var bad *signin.InvalidError
		if errors.As(err, &bad) {
			return engine.Config{}, gateway.Scan{}, fmt.Errorf("%s: %w: %+v", t.name, err, bad.Fields)
		}
		return engine.Config{}, gateway.Scan{}, err
	}
	if r.Settings.Outdated(target) {
		return engine.Config{}, gateway.Scan{}, fmt.Errorf("%s: outdated as soon as it is saved", t.name)
	}
	handover, err := engine.Handover(r.Set)
	if err != nil {
		return engine.Config{}, gateway.Scan{}, err
	}
	scan := gateway.Scan{
		Mode: gateway.LoginTest, Scope: sc, RequestsPerSecond: gateway.MaxRequestsPerSecond, AcceptInvalidCertificates: true,
		OwnConnections: r.Settings.HTTP != nil && r.Settings.HTTP.Scheme == signin.SchemeNTLM, Handover: handover,
	}
	for _, h := range slices.Concat(sc.Hosts, sc.SignIn) {
		scan.Approved = append(scan.Approved, gateway.Approval{Host: h, Address: scope.ThisComputerAddress})
	}
	if t.cert != "" {
		scan.ClientCertificate = &gateway.ClientCertificate{Hosts: r.Settings.Certificate.Hosts, PEM: gateway.Secret(r.Set[signin.KindCertificate].Reveal())}
	}
	return engine.Config{Method: r.Method, Settings: r.Settings, StartURL: start.Text, Scope: sc, Seconds: 90}, scan, nil
}

func prepare(dir string) error {
	if err := os.Mkdir(filepath.Join(dir, "stack"), 0o755); err != nil { //nolint:gosec // G301: the gateway runs as another user
		return err
	}
	if err := stack.Write(filepath.Join(dir, "stack", "stack.json"), stack.Info{
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, WrittenAt: time.Now(),
	}); err != nil {
		return err
	}
	for _, name := range []string{"customer", "stranger"} {
		b, err := certificate(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".pem"), b, 0o644); err != nil { //nolint:gosec // G306: thrown away after the check, and read by another user
			return err
		}
	}
	var list strings.Builder
	for i, t := range tests() {
		cfg, _, err := t.job(dir)
		if err != nil {
			return err
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, t.name+".env"), []byte(engine.ConfigEnv+"="+string(b)+"\n"), 0o600); err != nil { //nolint:gosec // the check's own directory
			return err
		}
		_, _ = fmt.Fprintln(&list, t.name, access(i))
	}
	return os.WriteFile(filepath.Join(dir, "cases"), []byte(list.String()), 0o600) //nolint:gosec // G703: the check's own directory
}

func certificate(name string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return slices.Concat(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), nil
}

func open(ctx context.Context, dir, name string) error {
	i, t, err := find(name)
	if err != nil {
		return err
	}
	_, scan, err := t.job(dir)
	if err != nil {
		return err
	}
	c := gateway.NewControl(gateway.ControlSocket)
	for {
		_, err := c.Open(ctx, access(i), scan)
		// It may be starting.
		if !errors.Is(err, gateway.ErrUnavailable) || ctx.Err() != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func end(ctx context.Context, name string) error {
	i, _, err := find(name)
	if err != nil {
		return err
	}
	st, err := gateway.NewControl(gateway.ControlSocket).Close(ctx, access(i))
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(st)
}

func verify(dir string) error {
	log, err := os.ReadFile(filepath.Join(dir, "app.log")) //nolint:gosec // the check's own directory
	if err != nil {
		return err
	}
	var errs []error
	all := tests()
	for _, t := range all {
		if err := t.verify(dir, string(log)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	_, _ = fmt.Printf("sign-in: %d logins ended as they should, each with one attempt, and showed no credential\n", len(all))
	return nil
}

func (t test) verify(dir, log string) error {
	read := func(kind string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, t.name+kind)) //nolint:gosec // the check's own directory
	}
	out, err := read(".out")
	if err != nil {
		return err
	}
	stderr, err := read(".err")
	if err != nil {
		return err
	}
	var r *engine.Result
	var steps []string
	for line := range bytes.Lines(out) {
		var l engine.Line
		if err := json.Unmarshal(line, &l); err != nil {
			return err
		}
		if l.Progress != nil && l.Progress.State != engine.Running {
			steps = append(steps, fmt.Sprintf("%s %s %d ms", l.Progress.Step, l.Progress.State, l.Progress.Millis))
		}
		r = l.Result
	}
	if r == nil {
		return fmt.Errorf("no result: %s", stderr)
	}
	picture := r.Picture
	r.Picture = nil
	text, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var errs []error
	if r.Status != t.status || r.Reason != t.reason || (t.step != "" && r.Step != t.step) ||
		!strings.Contains(r.Detail, t.detail) || !strings.Contains(string(text), t.proof) {
		errs = append(errs, fmt.Errorf("ended as %s after %q", text, steps))
	}
	if t.reason == engine.ReasonHost && (r.Host == nil || *r.Host != sso) {
		errs = append(errs, fmt.Errorf("the host out of the scope is %v", r.Host))
	}
	if t.picture != (len(picture) > 0) {
		errs = append(errs, fmt.Errorf("a picture of %d bytes", len(picture)))
	} else if t.picture {
		if _, err := png.DecodeConfig(bytes.NewReader(picture)); err != nil {
			errs = append(errs, err)
		}
	}
	if t.ends > 0 && (r.Ends == nil || time.Until(*r.Ends) > t.ends) {
		errs = append(errs, fmt.Errorf("the session ends at %v", r.Ends))
	}
	if t.attempts > 0 {
		user := t.in.Settings.Username
		if h := t.in.Settings.HTTP; h != nil && h.Domain != "" {
			user = h.Domain + `\` + user
		}
		if n := strings.Count(log, " attempt "+url.QueryEscape(user)+" "); n != t.attempts {
			errs = append(errs, fmt.Errorf("%d attempts to sign in, and not %d", n, t.attempts))
		}
		if n := strings.Count(log, " code "+url.QueryEscape(user)+" "); n > 1 {
			errs = append(errs, fmt.Errorf("%d attempts with a one-time code", n))
		}
	}
	state, err := read(".state")
	if err != nil {
		return err
	}
	var st gateway.State
	if err := json.Unmarshal(state, &st); err != nil {
		return err
	}
	for _, b := range st.Blocked {
		if t.reason != engine.ReasonHost {
			errs = append(errs, fmt.Errorf("the browser asked for %s (%s)", b.URL, b.Reason))
		}
	}
	// No credential anywhere that somebody can read, however it is written.
	var hide signin.Hider
	hide.Add(password, mistake, clientSecret, apiKey, seed, otherSeed, onceCookie, "shop number 7")
	settings, err := read(".env")
	if err != nil {
		return err
	}
	for name, b := range map[string][]byte{"the output": out, "the log of the job": stderr, "the gateway's state": state, "the settings": settings} {
		if hide.Hide(string(b)) != string(b) {
			errs = append(errs, fmt.Errorf("%s has a credential", name))
		}
	}
	return errors.Join(errs...)
}
