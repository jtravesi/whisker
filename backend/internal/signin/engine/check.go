package engine

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// maxCompared is how many pages are asked for with and without the session.
const maxCompared = 10

// signInRE finds the pages to sign in by their path.
var signInRE = regexp.MustCompile(`(?i)log[\-_]?in|sign[\-_]?in|\bauth|\bsso\b|\bcas\b|session|acceso|entrar|identif`)

// checker compares pages with the session and without it.
type checker struct {
	e *engine
	s *session
	// visitor is somebody who has not signed in, but has the cookies that
	// the application gives to anyone.
	visitor *session
	seen    map[string]bool
	// before are the cookies from before signing in.
	before map[string]string
	// signedOut: some page answered that there is no session.
	signedOut bool
	// answered: some page answered at all; if not, lost is why.
	answered bool
	lost     error
}

func (e *engine) newChecker(ctx context.Context, out *outcome) *checker {
	s := out.session
	c := &checker{e: e, s: s, before: out.before, visitor: newSession(), seen: map[string]bool{}}
	c.visitor.certificate = s.certificate
	_, _ = e.open(ctx, c.visitor, c.without(e.start))
	return c
}

func get(u *url.URL) message { return message{method: http.MethodGet, url: u} }

// without is a request of the visitor: also without the client certificate,
// when that is what signs in.
func (c *checker) without(u *url.URL) message {
	m := get(u)
	m.anonymous = c.e.cfg.Method == signin.MethodCertificate
	return m
}

// refused says whether an answer with HTTP authentication means that the
// credentials are wrong. Asking for more pages would be more attempts.
func (c *checker) refused(a *answer) error {
	if c.s.auth != nil && a.status == http.StatusUnauthorized && c.s.auth.goes(a.url) {
		return &failure{reason: ReasonCredentials, url: clean(a.url)}
	}
	return nil
}

// person checks the text that a person set.
func (c *checker) person(ctx context.Context, check signin.Check) (*Proof, error) {
	u, err := parse(check.URL)
	if err != nil {
		return nil, err
	}
	with, err := c.e.open(ctx, c.s, get(u))
	if err != nil && !away(with, err) {
		return nil, unreached(err, u)
	}
	if err := c.refused(with); err != nil {
		return nil, err
	}
	without, err := c.e.open(ctx, c.visitor, c.without(u))
	var blocked *blockedError
	switch {
	case errors.As(err, &blocked) && blocked.reason == gateway.ReasonClientCertificate:
		without = &answer{url: u}
	case err != nil && !away(without, err):
		return nil, unreached(err, u)
	}
	// An application that is failing proves nothing.
	for _, a := range []*answer{with, without} {
		if a.status >= 500 || a.status == http.StatusTooManyRequests {
			return nil, &failure{reason: ReasonPage, url: clean(a.url), detail: strconv.Itoa(a.status)}
		}
	}
	switch {
	case !shows(with, check):
		// Without the text, it may also be that the check is wrong.
		c.signedOut = c.signedOut || shut(with) || check.SignedOut && has(with, check.Text) || read(with).form
		return nil, nil
	case !lacks(without, check):
		return nil, &failure{reason: ReasonCheck, url: clean(u)}
	}
	p := &Proof{URL: clean(u), With: c.show(with), Without: c.show(without)}
	if check.SignedOut {
		p.Lacks = check.Text
	} else {
		p.Shows = check.Text
	}
	return c.carried(p, u), nil
}

func has(a *answer, text string) bool {
	return strings.Contains(string(a.body), text) || strings.Contains(read(a).text, text)
}

// shut: the page did not let in, so what it shows does not matter.
func shut(a *answer) bool {
	return a.status == 0 || a.status == http.StatusUnauthorized || a.status == http.StatusForbidden || a.location() != nil
}

// shows says whether a page is the one of who has signed in, and lacks
// whether it is the one of who has not. Some are neither.
func shows(a *answer, check signin.Check) bool {
	if check.SignedOut {
		return a.ok() && !has(a, check.Text)
	}
	return !shut(a) && has(a, check.Text)
}

func lacks(a *answer, check signin.Check) bool {
	return shut(a) || has(a, check.Text) == check.SignedOut
}

// away says whether a page redirected to a host that is out of the scope, as
// applications do to sign in somewhere else.
func away(a *answer, err error) bool {
	var blocked *blockedError
	return a != nil && errors.As(err, &blocked) && (blocked.reason == gateway.ReasonHost || blocked.reason == gateway.ReasonPath)
}

// find looks for a page that changes with the session, starting with those
// of the queue and going on with their links.
func (c *checker) find(ctx context.Context, queue []*url.URL) (*Proof, error) {
	for i := 0; i < len(queue) && len(c.seen) < maxCompared; i++ {
		u := *queue[i]
		u.Fragment = ""
		if c.seen[u.String()] || !c.e.allowed(&u) || outRE.MatchString(u.Path) || outRE.MatchString(u.RawQuery) {
			continue
		}
		c.seen[u.String()] = true
		with, err := c.e.send(ctx, c.s, get(&u))
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var f *failure
			if c.lost = unreached(err, &u); errors.As(c.lost, &f) && f.reason == ReasonCertificate {
				return nil, f
			}
			continue
		}
		c.answered = true
		if err := c.refused(with); err != nil {
			return nil, err
		}
		if p := c.compare(ctx, &u, with); p != nil {
			return c.carried(p, &u), nil
		}
		if next := with.location(); next != nil {
			queue = slices.Insert(queue, i+1, next)
		} else if with.ok() {
			queue = append(queue, c.e.pages(with)...)
		}
	}
	return nil, nil
}

func (c *checker) compare(ctx context.Context, u *url.URL, with *answer) *Proof {
	if c.e.asks(with) {
		c.signedOut = true
		return nil
	}
	if with.status >= 400 {
		return nil
	}
	without, err := c.e.send(ctx, c.visitor, c.without(u))
	var blocked *blockedError
	if errors.As(err, &blocked) && blocked.reason == gateway.ReasonClientCertificate {
		return &Proof{URL: clean(u), With: c.show(with)}
	}
	// An application that is failing proves nothing.
	if err != nil || without.status >= 500 || without.status == http.StatusTooManyRequests {
		return nil
	}
	p := &Proof{URL: clean(u), With: c.show(with), Without: c.show(without)}
	// A redirect proves nothing, because it can be to what is left to sign in.
	// The page where it goes is compared too. One that asks for a one-time
	// code is not signed in either.
	if !with.ok() || read(with).code {
		return nil
	}
	if words := c.words(p, with, without); !words && without.ok() {
		return nil
	}
	return p
}

// asks says whether an answer asks to sign in.
func (e *engine) asks(a *answer) bool {
	if a.status == http.StatusUnauthorized || a.status == http.StatusForbidden || a.status == http.StatusProxyAuthRequired {
		return true
	}
	next := a.location()
	return next != nil && (slices.Contains(e.cfg.Scope.SignIn, hostOf(next)) || signInRE.MatchString(next.Path) && !signInRE.MatchString(a.url.Path) || halfRE.MatchString(next.Path))
}

// words looks for what is only in one of the answers.
func (c *checker) words(p *Proof, with, without *answer) bool {
	in, out := read(with), read(without)
	if v := c.e.leaves(in); v != "" && c.e.leaves(out) == "" {
		p.Shows = v
		return true
	}
	if out.form && !in.form {
		p.SignInForm = true
		return true
	}
	// With the form still there, it may be what it says of a login that
	// failed.
	user := strings.ToLower(c.e.cfg.Settings.Username)
	if len(user) >= 3 && !in.form && strings.Contains(strings.ToLower(in.text), user) && !strings.Contains(strings.ToLower(out.text), user) {
		p.Shows = c.e.cfg.Settings.Username
		return true
	}
	return false
}

// leaves returns the text to sign out of a page, or empty.
func (e *engine) leaves(d document) string {
	if v := outRE.FindString(d.text); v != "" {
		return v
	}
	for _, l := range d.links {
		if outRE.MatchString(l.href) {
			if t := e.say(l.text); t != "" {
				return t
			}
			return outRE.FindString(l.href)
		}
	}
	return ""
}

func (c *checker) show(a *answer) Answer {
	out := Answer{Status: a.status}
	if next := a.location(); next != nil {
		out.Location = clean(next)
	}
	return out
}

// carried adds the names of what carries the session.
func (c *checker) carried(p *Proof, u *url.URL) *Proof {
	cookies, headers := c.s.carries(u)
	now, visitor := c.s.jar.values(u), c.visitor.jar.values(u)
	var others []string
	for _, name := range cookies {
		value := now[name]
		if v, ok := visitor[name]; ok && v == value {
			continue // anyone has it
		}
		// Many give a cookie to anyone and renew it here.
		if old, ok := c.before[name]; ok && old == value {
			others = append(others, name)
		} else {
			p.Cookies = append(p.Cookies, name)
		}
	}
	if len(p.Cookies) == 0 && len(headers) == 0 {
		p.Cookies = others
	}
	p.Headers, p.page = headers, u
	return p
}
