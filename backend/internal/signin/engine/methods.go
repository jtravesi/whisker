package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/signin"
)

// outcome is what a sign-in left, to check it and to explain why there is no
// session.
type outcome struct {
	session *session
	// last is the last page, which may be nil.
	last *answer
	// pages are those that the application asked for once signed in.
	pages []*url.URL
	// opened had a CAPTCHA, or the page of the login itself.
	captcha bool
	// message is what the page showed of an error.
	message string
	// coded: a one-time code was used. asks: the page still wants one.
	coded, asks bool
	// form: the page still wants the password.
	form bool
	// changed: there is a cookie or a header that was not there before.
	changed bool
	// before are the cookies that there were.
	before map[string]string
	// proof is what shows that there is a session.
	proof Proof
}

func (e *engine) secret(k signin.Kind) string { return e.creds[k] }

// mark returns the value of a mark. A code is made only when it is asked for.
func (e *engine) mark(code string) func(string) (string, bool) {
	return func(m string) (string, bool) {
		switch m {
		case "username":
			return e.cfg.Settings.Username, true
		case "password":
			return e.secret(signin.KindPassword), true
		case "code":
			return code, code != ""
		}
		return "", false
	}
}

// request sends a login request and reads the session from its answer.
func (e *engine) request(ctx context.Context) (*outcome, error) {
	r := e.cfg.Settings.Request
	out := &outcome{session: newSession()}
	u, err := parse(r.URL)
	if err != nil {
		return nil, err
	}
	referer := e.start
	var page document
	if r.OpenFirst != "" {
		e.enter(StepOpen)
		first, err := parse(r.OpenFirst)
		if err != nil {
			return nil, err
		}
		a, err := e.open(ctx, out.session, get(first))
		if err != nil {
			return nil, unreached(err, first)
		}
		// Some answer with the form and 401 to who has not signed in.
		if a.status >= 400 && a.status != http.StatusUnauthorized && a.status != http.StatusForbidden {
			return nil, &failure{reason: ReasonPage, url: clean(a.url), detail: strconv.Itoa(a.status)}
		}
		page, referer = read(a), a.url
		out.captcha = page.captcha
	}
	e.enter(StepSend)
	code := ""
	if strings.Contains(r.Body, "{{code}}") {
		if code, err = e.code(ctx); err != nil {
			return nil, err
		}
		out.coded = true
	}
	m := message{method: r.HTTPMethod, url: u, header: http.Header{
		"Accept": {"application/json, text/html;q=0.9, */*;q=0.8"},
		// Applications look at these to tell their own pages from others.
		"Origin": {(&url.URL{Scheme: referer.Scheme, Host: referer.Host}).String()}, "Referer": {clean(referer)},
	}}
	if r.JSON {
		m.header.Set("Content-Type", "application/json")
		m.body = jsonBody(r.Body, e.mark(code), page.hidden)
	} else {
		m.header.Set("Content-Type", "application/x-www-form-urlencoded")
		m.body = formBody(r.Body, e.mark(code), page.hidden)
	}
	if page.csrf != "" {
		m.header.Set("X-Csrf-Token", page.csrf)
	}
	if v := out.session.jar.values(u)["XSRF-TOKEN"]; v != "" {
		if v, err := url.PathUnescape(v); err == nil { // as JavaScript does
			m.header.Set("X-Xsrf-Token", v)
		}
	}
	out.before = out.session.jar.values(e.start)
	a, err := e.deliver(ctx, out.session, m)
	if err != nil {
		return nil, unreached(err, u)
	}
	if err := e.rejected(a, out.coded); err != nil {
		return nil, err
	}
	out.last = a
	if t := r.Token; t != nil {
		value, ok := "", false
		if strings.HasPrefix(t.Location, "$") {
			value, ok = at(a.body, t.Location)
		} else {
			value = a.header.Get(t.Location)
			ok = value != ""
		}
		if !ok || !sendable(value) {
			f := &failure{reason: ReasonNoSession, url: clean(u), detail: e.complaint(a)}
			if wrongRE.MatchString(f.detail) {
				f.reason = ReasonCredentials
			}
			return nil, f
		}
		e.hide.AddSession(value)
		name, template, _ := strings.Cut(t.Header, ":")
		h := header{name: http.CanonicalHeaderKey(name), hosts: r.Goes.Hosts, secure: r.Goes.Secure}
		h.value = signin.Fill(strings.TrimSpace(template), func(m string) (string, bool) { return value, m == "token" })
		if strings.EqualFold(name, "cookie") {
			h.cookie = true
			h.name, h.value, _ = strings.Cut(h.value, "=")
			if strings.Contains(value, ";") {
				// It would be several cookies.
				return nil, &failure{reason: ReasonNoSession, url: clean(u)}
			}
			h.older = out.session.jar.every(h.name)
		}
		out.session.headers = append(out.session.headers, h)
		if ends := signin.Expiry(signin.Secret(value)); ends != nil {
			out.session.ends = *ends
		}
		out.changed = true
	}
	if next := a.location(); next != nil && e.signs(next) {
		if last, err := e.open(ctx, out.session, get(next)); err == nil {
			out.last = last
		}
	}
	out.changed = out.changed || differ(out.before, out.session.jar.values(e.start))
	d := read(out.last)
	out.form = d.form
	return out, nil
}

// rejected explains an answer that says that the login did not work.
func (e *engine) rejected(a *answer, coded bool) error {
	switch {
	case a.status >= 500 || a.status == http.StatusNotFound || a.status == http.StatusMethodNotAllowed:
		return &failure{reason: ReasonPage, url: clean(a.url), detail: strconv.Itoa(a.status)}
	case a.status >= 400:
		f := &failure{reason: ReasonCredentials, url: clean(a.url), detail: e.complaint(a)}
		if f.detail == "" {
			f.detail = strconv.Itoa(a.status)
		}
		if coded && codeRE.MatchString(f.detail) {
			f.reason = ReasonCode
		}
		return f
	}
	return nil
}

// sendable says whether a value that the target gave can go in a header.
func sendable(v string) bool {
	return len(v) <= 16<<10 && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' })
}

func differ(before, after map[string]string) bool {
	for name, v := range after {
		if old, ok := before[name]; !ok || old != v {
			return true
		}
	}
	return false
}

// jsonBody replaces the marks in a body in JSON. Inside a text they are
// escaped, and outside they become one.
func jsonBody(template string, mark func(string) (string, bool), hidden []field) []byte {
	quoted := inQuotes(template)
	body := signin.FillAt(template, func(m string, at int) (string, bool) {
		v, ok := mark(m)
		if !ok {
			return "", false
		}
		b, _ := json.Marshal(v)
		if quoted(at) {
			b = b[1 : len(b)-1]
		}
		return string(b), true
	})
	// A field of the page, such as an anti-CSRF token, takes the place of
	// the one with its name.
	var object map[string]json.RawMessage
	if len(hidden) == 0 || json.Unmarshal([]byte(body), &object) != nil {
		return []byte(body)
	}
	changed := false
	for _, f := range hidden {
		if _, ok := object[f.name]; ok && !hasMark(template, f.name) {
			object[f.name], _ = json.Marshal(f.value)
			changed = true
		}
	}
	if b, err := json.Marshal(object); changed && err == nil {
		return b
	}
	return []byte(body)
}

// inQuotes says which places of a text in JSON are inside a string.
func inQuotes(text string) func(at int) bool {
	var ends []int // where strings start and end
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '\\' && len(ends)%2 == 1:
			i++
		case text[i] == '"':
			ends = append(ends, i)
		}
	}
	return func(at int) bool {
		n, _ := slices.BinarySearch(ends, at)
		return n%2 == 1
	}
}

// hasMark says whether the field of that name has a mark in the template.
func hasMark(template, name string) bool {
	quoted := inQuotes(template)
	var object map[string]any
	if json.Unmarshal([]byte(signin.FillAt(template, func(m string, at int) (string, bool) {
		return `"{{` + m + `}}"`, !quoted(at)
	})), &object) != nil {
		return true
	}
	v, _ := object[name].(string)
	return strings.Contains(v, "{{")
}

// formBody does the same in a form, where the fields of the page that are
// missing are added, as a browser would.
func formBody(template string, mark func(string) (string, bool), hidden []field) []byte {
	var pairs []string
	for p := range strings.SplitSeq(template, "&") {
		if p == "" {
			continue
		}
		name, _, _ := strings.Cut(p, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if i := slices.IndexFunc(hidden, func(f field) bool { return f.name == name }); i >= 0 {
			if !strings.Contains(p, "{{") {
				p = url.QueryEscape(name) + "=" + url.QueryEscape(hidden[i].value)
			}
			hidden = slices.Concat(hidden[:i], hidden[i+1:])
		}
		pairs = append(pairs, signin.Fill(p, func(m string) (string, bool) {
			v, ok := mark(m)
			return url.QueryEscape(v), ok
		}))
	}
	for _, f := range hidden {
		pairs = append(pairs, url.QueryEscape(f.name)+"="+url.QueryEscape(f.value))
	}
	return []byte(strings.Join(pairs, "&"))
}

// oauth asks for a token to the token URL (RFC 6749).
func (e *engine) oauth(ctx context.Context) (*outcome, error) {
	e.enter(StepSend)
	o := e.cfg.Settings.OAuth
	u, err := parse(o.TokenURL)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if o.PasswordGrant {
		form = url.Values{"grant_type": {"password"}, "username": {e.cfg.Settings.Username}, "password": {e.secret(signin.KindPassword)}}
	}
	if o.Scopes != "" {
		form.Set("scope", o.Scopes)
	}
	m := message{method: http.MethodPost, url: u, header: http.Header{
		"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"},
	}}
	if o.BasicHeader {
		credentials := basic(url.QueryEscape(o.ClientID), url.QueryEscape(e.secret(signin.KindClientSecret)))
		e.hide.Add(credentials)
		m.header.Set("Authorization", "Basic "+credentials)
	} else {
		form.Set("client_id", o.ClientID)
		form.Set("client_secret", e.secret(signin.KindClientSecret))
	}
	m.body = []byte(form.Encode())
	a, err := e.deliver(ctx, newSession(), m)
	if err != nil {
		return nil, unreached(err, u)
	}
	if err := e.rejected(a, false); err != nil {
		return nil, err
	}
	var token struct {
		AccessToken string      `json:"access_token"`
		TokenType   string      `json:"token_type"`
		ExpiresIn   json.Number `json:"expires_in"`
	}
	if json.Unmarshal(a.body, &token) != nil || token.AccessToken == "" || !sendable(token.AccessToken) {
		return nil, &failure{reason: ReasonNoSession, url: clean(u), detail: e.complaint(a)}
	}
	e.hide.AddSession(token.AccessToken)
	out := &outcome{session: newSession(), last: a, changed: true}
	out.session.headers = []header{{name: "Authorization", value: "Bearer " + token.AccessToken, hosts: o.Goes.Hosts, secure: o.Goes.Secure}}
	if n, err := token.ExpiresIn.Int64(); err == nil && n > 0 && n < 1<<31 {
		out.session.ends = time.Now().Add(time.Duration(n) * time.Second)
	} else if ends := signin.Expiry(signin.Secret(token.AccessToken)); ends != nil {
		out.session.ends = *ends
	}
	return out, nil
}

// carry is for the methods where every request has the credentials: HTTP
// authentication, tokens and the client certificate.
func (e *engine) carry(ctx context.Context) (*outcome, error) {
	e.enter(StepSend)
	out := &outcome{session: newSession(), changed: true}
	switch in := e.cfg.Settings; e.cfg.Method {
	case signin.MethodHTTP:
		a := &httpAuth{scheme: in.HTTP.Scheme, user: in.Username, password: e.secret(signin.KindPassword), host: in.HTTP.Host, secure: in.HTTP.Secure}
		if in.HTTP.Domain != "" {
			a.user = in.HTTP.Domain + `\` + a.user
		}
		e.hide.Add(basic(a.user, a.password))
		out.session.auth = a
	case signin.MethodToken:
		for _, t := range in.Tokens.Items {
			v := e.secret(t.Kind())
			out.session.headers = append(out.session.headers, header{name: t.Name, value: v, hosts: in.Tokens.Hosts, secure: in.Tokens.Secure, cookie: t.Cookie})
			if t.ExpiresAt != nil && (out.session.ends.IsZero() || t.ExpiresAt.Before(out.session.ends)) {
				out.session.ends = *t.ExpiresAt
			}
		}
	case signin.MethodCertificate:
		out.session.certificate = true
	}
	a, err := e.open(ctx, out.session, get(e.start))
	if err != nil {
		return nil, unreached(err, e.start)
	}
	if auth := out.session.auth; auth != nil && a.status == http.StatusUnauthorized && auth.goes(a.url) {
		return nil, &failure{reason: ReasonCredentials, url: clean(a.url), detail: e.complaint(a)}
	}
	out.last = a
	return out, nil
}
