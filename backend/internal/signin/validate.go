package signin

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

var (
	// Names of headers and cookies (RFC 9110, token).
	tokenRE    = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
	jsonPathRE = regexp.MustCompile(`^\$(\.[A-Za-z0-9_-]+|\[[0-9]{1,4}\]|\['[^'\\]+'\])+$`)
	jwtRE      = regexp.MustCompile(`[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*`)
)

// Headers that belong to the connection, or that would change where a
// request goes. Cookies have their own kind of token.
var reservedHeaders = []string{
	"connection", "content-encoding", "content-length", "content-type", "cookie", "expect", "forwarded", "host", "keep-alive",
	"proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
}

// Target is what a test user depends on.
type Target struct {
	// Start is the start URL's host, and Secure whether it is https.
	Start  scope.Host
	Secure bool
	Scope  scope.Scope
}

// Saved is a test user before an edit.
type Saved struct {
	Method   Method
	Settings Settings
	// Kinds has the credentials it has, and whether they can be read with
	// the current key.
	Kinds map[Kind]bool
}

// Result is a test user as it is stored.
type Result struct {
	Name     string
	Method   Method
	Settings Settings
	// Set has the new credentials, and Keep the saved ones that stay. Any
	// other saved one is deleted.
	Set  map[Kind]Secret
	Keep []Kind
}

type normaliser struct {
	bad    InvalidError
	in     Input
	target Target
	// saved is nil when the test user is new.
	saved *Saved
	out   Result
	// opened: a certificate comes with it. again: the token of a login would go
	// where it did not, so all that gets it has to come again.
	opened, again bool
}

// Normalise returns the input as it is stored, or an *InvalidError. cert is
// the certificate that comes with it, if any, already opened; saved is the
// test user before the edit, or nil.
//
// Saved credentials are kept only for the addresses they were typed for
// (SEC-44): otherwise, whoever edits a test user could send them to a place
// of their own.
func (in Input) Normalise(t Target, cert *OpenedCertificate, saved *Saved) (Result, error) {
	n := &normaliser{in: in, target: t, saved: saved, opened: cert != nil, out: Result{Method: in.Method, Set: map[Kind]Secret{}}}
	n.out.Name = strings.TrimSpace(in.Name)
	switch c := utf8.RuneCountInString(n.out.Name); {
	case c < 1 || !printable(n.out.Name):
		n.bad.add(FieldName, ReasonInvalid)
	case c > MaxNameLength:
		n.bad.add(FieldName, ReasonOutOfRange)
	}
	n.method()
	n.certificate(cert)
	n.check()
	if len(n.bad.Fields) > 0 {
		return Result{}, &n.bad
	}
	return n.out, nil
}

// uses says what a method needs besides its own settings.
type uses struct {
	username, password bool
	// code: it can send a one-time code; asks: it does, as written.
	code, asks bool
	// codeField is where a missing mark or step belongs.
	codeField Field
	// same: the saved credentials would go where they were typed for.
	same bool
	// unknown: what says all this could not be read, which is an error
	// already. The rest would only confuse.
	unknown bool
}

func (n *normaliser) method() {
	in, c := n.in.Settings, n.in.Credentials
	blocks := map[Method]bool{
		MethodPage: in.Page != nil, MethodRequest: in.Request != nil, MethodOAuth: in.OAuth != nil, MethodHTTP: in.HTTP != nil,
		MethodToken: in.Tokens != nil, MethodScript: in.Script != nil,
	}
	for m, set := range blocks {
		if set != (m == n.in.Method) {
			n.bad.add(FieldMethod, ReasonInvalid)
			return
		}
	}
	// What the method has no use for is refused, not forgotten in silence.
	n.unused(FieldClientSecret, c.ClientSecret != "", MethodOAuth)
	n.unused(FieldStepValues, len(c.StepValues) > 0, MethodPage)
	n.unused(FieldTokenValues, len(c.TokenValues) > 0, MethodToken)
	n.unused(FieldScript, c.Script != "", MethodScript)

	var u uses
	switch n.in.Method {
	case MethodPage:
		u = n.page(*in.Page)
	case MethodRequest:
		u = n.request(*in.Request)
	case MethodOAuth:
		u = n.oauth(*in.OAuth)
	case MethodHTTP:
		u = n.http(*in.HTTP)
	case MethodToken:
		n.tokens(*in.Tokens)
	case MethodScript:
		u = n.script(*in.Script)
	case MethodCertificate:
		if in.Certificate == nil {
			n.bad.add(FieldCertificate, ReasonRequired)
		}
	default:
		n.bad.add(FieldMethod, ReasonInvalid)
		return
	}
	if u.unknown {
		return
	}
	n.username(u)
	switch {
	case u.password:
		n.credential(KindPassword, FieldPassword, n.text(FieldPassword, c.Password), u.same)
	case c.Password != "":
		n.bad.add(FieldPassword, ReasonNotAllowed)
	}
	n.totp(u)
}

func (n *normaliser) unused(f Field, set bool, m Method) {
	if set && n.in.Method != m {
		n.bad.add(f, ReasonNotAllowed)
	}
}

func (n *normaliser) username(u uses) {
	name := strings.TrimSpace(n.in.Settings.Username)
	switch {
	case !u.username && name != "":
		n.bad.add(FieldUsername, ReasonNotAllowed)
	case u.username && name == "":
		n.bad.add(FieldUsername, ReasonRequired)
	// Whatever replaces the marks could take one here for its own, and send
	// the password where the user name goes, which is not hidden.
	case !printable(name), strings.Contains(name, "{{"), strings.Contains(name, "}}"):
		n.bad.add(FieldUsername, ReasonInvalid)
	case len(name) > maxUsername:
		n.bad.add(FieldUsername, ReasonOutOfRange)
	}
	n.out.Settings.Username = name
}

// text checks a credential that is typed in one line. It returns nothing
// when it is wrong, and says so.
func (n *normaliser) text(f Field, s Secret) *Secret {
	if len(s) > maxSecret {
		n.bad.add(f, ReasonOutOfRange)
		return nil
	}
	if !oneLine(s.Reveal()) {
		n.bad.add(f, ReasonInvalid)
		return nil
	}
	return &s
}

// credential stores a new value, or keeps the saved one when it would go to
// the same place. value is nil when it was already refused.
func (n *normaliser) credential(k Kind, f Field, value *Secret, same bool) {
	if r := n.store(k, value, same); r != "" {
		n.bad.add(f, r)
	}
}

func (n *normaliser) store(k Kind, value *Secret, same bool) Reason {
	if value == nil {
		return ""
	}
	if *value != "" {
		n.out.Set[k] = *value
		return ""
	}
	if n.saved == nil {
		return ReasonRequired
	}
	readable, has := n.saved.Kinds[k]
	switch {
	case !has:
		return ReasonRequired
	case !same || !readable || n.saved.Method != n.in.Method:
		return ReasonAgain
	}
	n.out.Keep = append(n.out.Keep, k)
	return ""
}

// before returns the saved settings, empty when the method is another.
func (n *normaliser) before() Settings {
	if n.saved == nil || n.saved.Method != n.in.Method {
		return Settings{}
	}
	return n.saved.Settings
}

// address checks an address that the credentials go to: in the scope, or on
// a sign-in host.
func (n *normaliser) address(f Field, raw string, parse func(string) (scope.URL, error)) string {
	if strings.TrimSpace(raw) == "" {
		n.bad.add(f, ReasonRequired)
		return ""
	}
	u, err := parse(raw)
	switch {
	case err != nil:
		n.bad.add(f, ReasonInvalid)
	case !reaches(n.target.Scope, u):
		n.bad.add(f, ReasonOutOfScope)
	}
	return u.Text
}

func (n *normaliser) page(in Page) uses {
	out := Page{URL: n.address(FieldLoginURL, in.URL, parsePageURL)}
	u := uses{username: true, password: true, code: true, asks: len(in.Steps) == 0, codeField: FieldSteps}
	values, password := 0, false
	if len(in.Steps) > MaxSteps {
		n.bad.add(FieldSteps, ReasonOutOfRange)
		in.Steps = nil
	}
	for i, s := range in.Steps {
		step := Step{Action: s.Action}
		switch s.Action {
		case ActionClick, ActionUsername, ActionPassword, ActionCode, ActionValue:
			step.Selector = strings.TrimSpace(s.Selector)
			switch {
			case step.Selector == "":
				n.bad.addAt(FieldSteps, i, ReasonRequired)
			case len(step.Selector) > maxSelector:
				n.bad.addAt(FieldSteps, i, ReasonOutOfRange)
			case !printable(step.Selector):
				n.bad.addAt(FieldSteps, i, ReasonInvalid)
			}
		case ActionEnter:
		case ActionWait:
			step.Seconds = s.Seconds
			if s.Seconds < 1 || s.Seconds > maxWait {
				n.bad.addAt(FieldSteps, i, ReasonOutOfRange)
			}
		default:
			n.bad.addAt(FieldSteps, i, ReasonInvalid)
		}
		password = password || s.Action == ActionPassword
		u.asks = u.asks || s.Action == ActionCode
		if s.Action == ActionValue {
			values++
		}
		out.Steps = append(out.Steps, step)
	}
	if len(in.Steps) > 0 && !password {
		n.bad.add(FieldSteps, ReasonInvalid)
	}
	if old := n.before().Page; old != nil {
		u.same = old.URL == out.URL && slices.Equal(old.Steps, out.Steps)
	}
	n.out.Settings.Page = &out
	n.stepValues(values, u.same)
	return u
}

// stepValues stores the values that steps type, all together: they are
// known by their order.
func (n *normaliser) stepValues(want int, same bool) {
	in := n.in.Credentials.StepValues
	if want == 0 {
		if len(in) > 0 {
			n.bad.add(FieldStepValues, ReasonNotAllowed)
		}
		return
	}
	var value Secret
	if len(in) > 0 {
		if len(in) != want {
			n.bad.add(FieldStepValues, ReasonInvalid)
			return
		}
		plain := make([]string, want)
		for i, v := range in {
			plain[i] = v.Reveal()
			switch {
			case v == "":
				n.bad.addAt(FieldStepValues, i, ReasonRequired)
			case len(v) > maxSecret:
				n.bad.addAt(FieldStepValues, i, ReasonOutOfRange)
			case !oneLine(plain[i]):
				n.bad.addAt(FieldStepValues, i, ReasonInvalid)
			}
		}
		b, err := json.Marshal(plain)
		if err != nil {
			n.bad.add(FieldStepValues, ReasonInvalid)
			return
		}
		value = Secret(b)
	}
	n.credential(KindStepValues, FieldStepValues, &value, same)
}

func (n *normaliser) request(in Request) uses {
	out := Request{HTTPMethod: in.HTTPMethod, JSON: in.JSON, Body: in.Body, URL: n.address(FieldRequestURL, in.URL, scope.ParseURL)}
	if in.HTTPMethod != "POST" && in.HTTPMethod != "PUT" {
		n.bad.add(FieldRequestURL, ReasonInvalid)
	}
	if strings.TrimSpace(in.OpenFirst) != "" {
		out.OpenFirst = n.address(FieldOpenFirst, in.OpenFirst, scope.ParseURL)
	}
	used, ok := marksOf(in.Body)
	switch {
	case strings.TrimSpace(in.Body) == "":
		n.bad.add(FieldRequestBody, ReasonRequired)
	case len(in.Body) > maxBody:
		n.bad.add(FieldRequestBody, ReasonOutOfRange)
	// Without the mark, the password would be in the body, where people can
	// read it.
	case !ok || !slices.Contains(used, "password"),
		in.JSON && !json.Valid([]byte(markRE.ReplaceAllString(in.Body, "0"))),
		!in.JSON && !oneLine(in.Body),
		!utf8.ValidString(in.Body):
		n.bad.add(FieldRequestBody, ReasonInvalid)
	}
	if in.Token != nil {
		out.Token = n.answerToken(*in.Token)
	}
	u := uses{
		username: slices.Contains(used, "username"), password: true,
		code: true, asks: slices.Contains(used, "code"), codeField: FieldRequestBody, unknown: !ok || strings.TrimSpace(in.Body) == "",
	}
	// Like the client secret and the password of OAuth 2.0, below.
	typed := n.in.Credentials.Password
	if u.asks && n.in.Credentials.TOTPSeed == "" {
		typed = ""
	}
	if old := n.before().Request; old != nil {
		u.same = old.HTTPMethod == out.HTTPMethod && old.URL == out.URL && old.OpenFirst == out.OpenFirst && old.JSON == out.JSON &&
			old.Body == out.Body && equal(old.Token, out.Token)
		out.Goes, u.same = n.goes(old.Goes, typed, u.same)
	} else {
		out.Goes, _ = n.goes(Destination{}, typed, false)
	}
	n.out.Settings.Request = &out
	return u
}

func (n *normaliser) answerToken(in AnswerToken) *AnswerToken {
	out := AnswerToken{Location: strings.TrimSpace(in.Location), Header: strings.TrimSpace(in.Header)}
	known := tokenRE
	if strings.HasPrefix(out.Location, "$") {
		known = jsonPathRE
	}
	if len(out.Location) > maxSelector || !printable(out.Location) || !known.MatchString(out.Location) {
		n.bad.add(FieldTokenLocation, ReasonInvalid)
	}
	name, value, ok := strings.Cut(out.Header, ":")
	marks := markRE.FindAllString(value, -1)
	reserved := slices.Contains(reservedHeaders, strings.ToLower(name)) && !strings.EqualFold(name, "cookie")
	if !ok || !tokenRE.MatchString(name) || reserved || len(marks) != 1 || marks[0] != "{{token}}" || !headerValue(value) || len(out.Header) > maxSelector {
		n.bad.add(FieldTokenHeader, ReasonInvalid)
	}
	return &out
}

func (n *normaliser) oauth(in OAuth) uses {
	out := OAuth{
		TokenURL: n.address(FieldTokenURL, in.TokenURL, scope.ParseURL), PasswordGrant: in.PasswordGrant, BasicHeader: in.BasicHeader,
		ClientID: strings.TrimSpace(in.ClientID), Scopes: strings.Join(strings.Fields(in.Scopes), " "),
	}
	switch {
	case out.ClientID == "":
		n.bad.add(FieldClientID, ReasonRequired)
	case len(out.ClientID) > maxUsername:
		n.bad.add(FieldClientID, ReasonOutOfRange)
	case !printable(out.ClientID):
		n.bad.add(FieldClientID, ReasonInvalid)
	}
	switch {
	case len(out.Scopes) > maxScopes:
		n.bad.add(FieldScopes, ReasonOutOfRange)
	case !printable(out.Scopes):
		n.bad.add(FieldScopes, ReasonInvalid)
	}
	u := uses{username: in.PasswordGrant, password: in.PasswordGrant}
	// The token goes to other hosts only for who types all that gets it: with
	// one of the two, the other would be the saved one.
	typed := n.in.Credentials.ClientSecret
	if in.PasswordGrant && n.in.Credentials.Password == "" {
		typed = ""
	}
	if old := n.before().OAuth; old != nil {
		u.same = old.TokenURL == out.TokenURL && old.PasswordGrant == out.PasswordGrant && old.BasicHeader == out.BasicHeader
		out.Goes, u.same = n.goes(old.Goes, typed, u.same)
	} else {
		out.Goes, _ = n.goes(Destination{}, typed, false)
	}
	n.out.Settings.OAuth = &out
	n.credential(KindClientSecret, FieldClientSecret, n.text(FieldClientSecret, n.in.Credentials.ClientSecret), u.same)
	return u
}

// goes says where the token that a sign-in gets is sent: where it did, when
// the credentials are the saved ones, and otherwise to the target as it is
// now. It also returns whether the saved ones can still be used.
func (n *normaliser) goes(old Destination, typed Secret, same bool) (Destination, bool) {
	if n.in.Settings.Certificate != nil && !n.opened {
		typed = "" // the saved certificate may be what gets the token
	}
	now := Destination{Hosts: slices.Clone(n.target.Scope.Hosts), Secure: n.target.Secure}
	if typed != "" || !same {
		return now, same
	}
	if old.outdated(n.target) {
		n.again = true
		return now, false
	}
	return old, true
}

func (n *normaliser) http(in HTTPAuth) uses {
	out := HTTPAuth{Scheme: in.Scheme, Domain: strings.TrimSpace(in.Domain), Host: n.target.Start, Secure: n.target.Secure}
	switch in.Scheme {
	case SchemeBasic, SchemeDigest:
		if out.Domain != "" {
			n.bad.add(FieldDomain, ReasonNotAllowed)
		}
	case SchemeNTLM:
		if len(out.Domain) > maxUsername || !printable(out.Domain) {
			n.bad.add(FieldDomain, ReasonInvalid)
		}
	default:
		n.bad.add(FieldMethod, ReasonInvalid)
	}
	u := uses{username: true, password: true}
	if old := n.before().HTTP; old != nil {
		u.same = old.Scheme == out.Scheme && old.Host == out.Host && (out.Secure || !old.Secure)
	}
	n.out.Settings.HTTP = &out
	return u
}

func (n *normaliser) tokens(in Tokens) {
	out := Tokens{Hosts: n.hosts(FieldTokenHosts, in.Hosts, n.target.Scope.Hosts), Secure: n.target.Secure}
	n.out.Settings.Tokens = &out
	var old Tokens
	if t := n.before().Tokens; t != nil {
		old = *t
	}
	values := n.in.Credentials.TokenValues
	switch {
	case len(in.Items) == 0:
		n.bad.add(FieldTokens, ReasonRequired)
		return
	case len(in.Items) > MaxTokens:
		n.bad.add(FieldTokens, ReasonOutOfRange)
		return
	case len(values) > 0 && len(values) != len(in.Items):
		n.bad.add(FieldTokenValues, ReasonInvalid)
		return
	}
	same := within(out.Hosts, old.Hosts) && (out.Secure || !old.Secure)
	seen := map[Kind]bool{}
	for i, t := range in.Items {
		item := TokenItem{Cookie: t.Cookie, Name: strings.TrimSpace(t.Name)}
		k := item.Kind()
		switch {
		case item.Name == "":
			n.bad.addAt(FieldTokens, i, ReasonRequired)
			continue
		case !tokenRE.MatchString(item.Name) || (!item.Cookie && slices.Contains(reservedHeaders, strings.ToLower(item.Name))):
			n.bad.addAt(FieldTokens, i, ReasonInvalid)
			continue
		case seen[k]:
			n.bad.addAt(FieldTokens, i, ReasonDuplicate)
			continue
		}
		seen[k] = true
		var value Secret
		if len(values) > 0 {
			value = Secret(strings.TrimSpace(values[i].Reveal()))
		}
		if value == "" {
			// The date goes with the value that stays.
			for _, o := range old.Items {
				if o.Kind() == k {
					item.ExpiresAt = o.ExpiresAt
				}
			}
		} else {
			switch v := value.Reveal(); {
			case len(v) > maxValue:
				n.bad.addAt(FieldTokenValues, i, ReasonOutOfRange)
				continue
			case !headerValue(v) || (item.Cookie && strings.ContainsAny(v, "; ,\"\\") && !quoted(v)):
				n.bad.addAt(FieldTokenValues, i, ReasonInvalid)
				continue
			}
			item.ExpiresAt = Expiry(value)
		}
		if r := n.store(k, &value, same); r != "" {
			n.bad.addAt(FieldTokenValues, i, r)
		}
		out.Items = append(out.Items, item)
	}
}

func (n *normaliser) script(in Script) uses {
	u := uses{code: true, codeField: FieldScript}
	raw := n.in.Credentials.Script
	var facts Script
	if raw == "" {
		// The saved one stays, and it goes where it went.
		if old := n.before().Script; old != nil {
			facts, u.same = *old, true
			if s := n.target.Scope; !within(old.Hosts, slices.Concat(s.Hosts, s.SignIn)) {
				n.bad.add(FieldScript, ReasonOutOfScope)
			}
		}
	} else {
		clean, f, bad := parseScript(raw, n.target.Scope)
		if bad != nil {
			e := FieldError{Field: FieldScript, Reason: bad.reason, Detail: bad.detail}
			if bad.statement >= 0 {
				e.Index = &bad.statement
			}
			n.bad.Fields = append(n.bad.Fields, e)
			return uses{unknown: true}
		}
		raw, facts = clean, f
		if facts.FileName = fileName(in.FileName); facts.FileName == "" {
			facts.FileName = "script.zst"
		}
	}
	n.out.Settings.Script = &facts
	n.credential(KindScript, FieldScript, &raw, u.same)
	u.username, u.password = slices.Contains(facts.Marks, "username"), slices.Contains(facts.Marks, "password")
	u.asks = slices.Contains(facts.Marks, "code")
	return u
}

func (n *normaliser) totp(u uses) {
	seed, t := n.in.Credentials.TOTPSeed, n.in.Settings.TOTP
	if t == nil {
		if seed != "" {
			n.bad.add(FieldTOTPSeed, ReasonNotAllowed)
		}
		// A page without steps is asked for a code only when there is one.
		automatic := n.in.Method == MethodPage && len(n.in.Settings.Page.Steps) == 0
		if u.asks && !automatic {
			n.bad.add(FieldTOTP, ReasonNoTOTP)
		}
		return
	}
	if !u.code {
		n.bad.add(FieldTOTP, ReasonNotAllowed)
		return
	}
	if !u.asks {
		n.bad.add(u.codeField, ReasonNoCode)
	}
	out := *t
	if seed != "" {
		clean, settings, ok := parseSeed(seed, out)
		if !ok {
			n.bad.add(FieldTOTPSeed, ReasonInvalid)
			return
		}
		seed, out = clean, settings
	} else if !out.valid() {
		n.bad.add(FieldTOTP, ReasonInvalid)
		return
	}
	n.out.Settings.TOTP = &out
	n.credential(KindTOTPSeed, FieldTOTPSeed, &seed, u.same)
}

func (n *normaliser) certificate(opened *OpenedCertificate) {
	in := n.in.Settings.Certificate
	if in == nil {
		if opened != nil {
			n.bad.add(FieldCertificate, ReasonNotAllowed)
		}
		return
	}
	s := n.target.Scope
	out := Certificate{Hosts: n.hosts(FieldCertificateHosts, in.Hosts, slices.Concat(s.Hosts, s.SignIn))}
	var value Secret
	var same bool
	switch old := n.before().Certificate; {
	case opened != nil && opened.Problem != "":
		n.bad.add(opened.Field, opened.Problem)
		return
	case opened != nil:
		value = opened.PEM
		out.Subject, out.Issuer, out.NotAfter = opened.Subject, opened.Issuer, opened.NotAfter
	case old != nil:
		same = within(out.Hosts, old.Hosts) && !n.again
		out.Subject, out.Issuer, out.NotAfter = old.Subject, old.Issuer, old.NotAfter
	}
	n.out.Settings.Certificate = &out
	n.credential(KindCertificate, FieldCertificate, &value, same)
}

// hosts checks which hosts receive something: at least one of those allowed.
func (n *normaliser) hosts(f Field, in, allowed []scope.Host) []scope.Host {
	if len(in) == 0 {
		n.bad.add(f, ReasonRequired)
		return nil
	}
	if len(in) > len(allowed) {
		n.bad.add(f, ReasonOutOfRange)
		return nil
	}
	out := make([]scope.Host, 0, len(in))
	for i, raw := range in {
		h, err := scope.ParseHost(raw.Name, raw.Port)
		switch {
		case err != nil:
			n.bad.addAt(f, i, ReasonInvalid)
		case slices.Contains(out, h):
			n.bad.addAt(f, i, ReasonDuplicate)
		case !slices.Contains(allowed, h):
			n.bad.addAt(f, i, ReasonOutOfScope)
		default:
			out = append(out, h)
		}
	}
	return out
}

// check is requested both with and without the session, so its page has to
// be one that scans can reach.
func (n *normaliser) check() {
	in := n.in.Settings.Check
	if in == nil {
		return
	}
	out := Check{Text: in.Text, SignedOut: in.SignedOut}
	u, err := scope.ParseURL(in.URL)
	switch {
	case strings.TrimSpace(in.URL) == "":
		n.bad.add(FieldCheckURL, ReasonRequired)
	case err != nil:
		n.bad.add(FieldCheckURL, ReasonInvalid)
	case !n.target.Scope.Allows(u.Host, u.Path):
		n.bad.add(FieldCheckURL, ReasonOutOfScope)
	}
	out.URL = u.Text
	switch {
	case strings.TrimSpace(in.Text) == "":
		n.bad.add(FieldCheckText, ReasonRequired)
	case utf8.RuneCountInString(in.Text) > maxText:
		n.bad.add(FieldCheckText, ReasonOutOfRange)
	case !oneLine(in.Text):
		n.bad.add(FieldCheckText, ReasonInvalid)
	}
	n.out.Settings.Check = &out
}

// parsePageURL is scope.ParseURL for a page that a browser opens, which can
// have a fragment: single-page applications have their login in one.
func parsePageURL(raw string) (scope.URL, error) {
	base, fragment, has := strings.Cut(strings.TrimSpace(raw), "#")
	u, err := scope.ParseURL(base)
	if err != nil || !has {
		return u, err
	}
	u.Text += "#" + fragment
	if len(u.Text) > scope.MaxURLBytes || strings.ContainsFunc(fragment, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return scope.URL{}, scope.ErrInvalidURL
	}
	return u, nil
}

func reaches(s scope.Scope, u scope.URL) bool {
	return s.Allows(u.Host, u.Path) || slices.Contains(s.SignIn, u.Host)
}

// marksOf returns the marks of a text, or false when it has an unknown one.
func marksOf(text string) (used []string, ok bool) {
	for _, m := range markRE.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(marks, m[1]) {
			return nil, false
		}
		used = append(used, m[1])
	}
	return used, true
}

// Expiry reads when a token ends, if it is one that says so (JWT). Nothing
// depends on it but a notice, so its signature does not matter.
func Expiry(s Secret) *time.Time {
	m := jwtRE.FindStringSubmatch(s.Reveal())
	if m == nil {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	// 1e11 seconds is the year 5138.
	if json.Unmarshal(b, &claims) != nil || claims.Exp <= 0 || claims.Exp > 1e11 {
		return nil
	}
	return new(time.Unix(int64(claims.Exp), 0).UTC())
}

func equal(a, b *AnswerToken) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

func within(some, all []scope.Host) bool {
	return !slices.ContainsFunc(some, func(h scope.Host) bool { return !slices.Contains(all, h) })
}

func quoted(v string) bool {
	return len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' && !strings.ContainsAny(v[1:len(v)-1], "; ,\"\\")
}

// headerValue reports whether v can be sent in a header as it is.
func headerValue(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool { return (r < ' ' && r != '\t') || r > '~' })
}

func oneLine(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

func printable(s string) bool {
	return oneLine(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Cf, r) })
}
