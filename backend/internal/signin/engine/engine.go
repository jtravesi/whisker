package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ntlmssp "github.com/Azure/go-ntlmssp"

	"github.com/jtravesi/whisker/backend/internal/signin"
)

// reserve is the part of the time that is left to take the picture and say
// how it ended.
const reserve = 8 * time.Second

type engine struct {
	cfg   Config
	creds Credentials
	start *url.URL
	log   *slog.Logger
	out   io.Writer
	hide  signin.Hider

	// shared is for everything but NTLM, which signs in a connection: it has
	// one of its own.
	shared, single *http.Transport

	browser *browser
	watcher *observer
	// close ends the watcher.
	close func()
	// ended is the address of the last page, and picture is one of it.
	ended   string
	picture []byte

	step    Step
	index   *int
	entered time.Time
	// used is the number of the last one-time code.
	used int64
	// shown are the messages that the page had before sending the credentials,
	// and typed is the label of the field where the password went, once sent.
	shown []string
	typed string
	// secretTyped: a credential was typed, and the next click sends it.
	secretTyped bool
}

// Run signs in and writes how it goes, one JSON line at a time, on out. An
// error means that there is no result, and never has a credential. socket is
// the one of the gateway's proxy.
func Run(ctx context.Context, cfg Config, creds Credentials, socket string, out io.Writer, log *slog.Logger) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	e := &engine{cfg: cfg, creds: creds, out: out, log: log, used: cfg.LastCode, shared: newTransport(socket), single: newTransport(socket)}
	e.single.MaxConnsPerHost = 1
	var err error
	if e.start, err = parse(cfg.StartURL); err != nil {
		return err
	}
	e.creds.HideIn(&e.hide)
	limited, cancel := context.WithTimeout(ctx, max(time.Duration(cfg.Seconds)*time.Second-reserve, time.Second))
	defer cancel()
	defer func() {
		if e.browser != nil {
			e.browser.stop()
		}
		if e.close != nil {
			e.close()
		}
	}()
	result, err := e.run(limited)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var f *failure
		switch {
		case limited.Err() != nil:
			f = &failure{reason: ReasonTimeout}
		case !errors.As(err, &f):
			return err
		}
		result = e.failed(f)
	}
	if result.Status != Passed {
		last, cancel := context.WithTimeout(ctx, reserve*3/4)
		defer cancel()
		e.snap(last)
		result.Picture = e.picture
		if result.URL == "" {
			result.URL = e.ended
		}
	}
	return e.write(Line{Result: e.hidden(result)})
}

// HideIn tells what to hide.
func (c Credentials) HideIn(h *signin.Hider) {
	for k, v := range c {
		switch k {
		case signin.KindStepValues:
			h.Add(decodeList(v)...)
		case signin.KindScript:
			// What it types may be a credential that is not in a mark.
			script, err := signin.ReadScript(signin.Secret(v))
			if err != nil {
				continue // it is not run either
			}
			for _, st := range script.Statements {
				if st.ElementType == "ZestClientElementSendKeys" && st.Value != nil {
					h.Add(signin.Literals(*st.Value)...)
				}
			}
			for _, value := range script.Values {
				h.Add(signin.Literals(value)...)
			}
		case signin.KindCertificate:
		default:
			h.Add(v)
			// "Bearer …": also the token alone.
			if _, token, ok := strings.Cut(v, " "); ok && len(token) >= 16 {
				h.Add(token)
			}
		}
	}
}

func decodeList(raw string) []string {
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (e *engine) write(l Line) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = e.out.Write(append(b, '\n'))
	return err
}

// enter starts a step, and with it ends the one before.
func (e *engine) enter(s Step) {
	if s == e.step {
		return
	}
	e.leave(Done)
	// What the method has, but did not need.
	all := Steps(e.cfg.Method, e.cfg.Settings)
	from, to := slices.Index(all, e.step), slices.Index(all, s)
	for i := from + 1; i < to; i++ {
		_ = e.write(Line{Progress: &Progress{Step: all[i], State: Skipped}})
	}
	e.step, e.entered = s, time.Now()
	_ = e.write(Line{Progress: &Progress{Step: s, State: Running}})
}

func (e *engine) leave(s State) {
	if e.step != "" {
		_ = e.write(Line{Progress: &Progress{Step: e.step, State: s, Millis: time.Since(e.entered).Milliseconds()}})
	}
}

func (e *engine) failed(f *failure) *Result {
	r := &Result{Status: Failed, Step: e.step, Index: e.index, Reason: f.reason, Detail: f.detail, Gateway: f.gateway, URL: f.url, Host: f.host}
	if f.reason == ReasonSame || f.reason == ReasonCheck {
		r.Status = NotConfirmed
	}
	return r
}

// hidden hides what is known in the texts of the result.
func (e *engine) hidden(r *Result) *Result {
	texts := []*string{&r.Detail, &r.URL}
	if p := r.Proof; p != nil {
		texts = append(texts, &p.URL, &p.Shows, &p.Lacks, &p.With.Location, &p.Without.Location)
	}
	for _, t := range texts {
		*t = e.hide.Hide(*t)
	}
	// The target chooses these names too.
	if r.Host != nil && e.hide.Hide(r.Host.Name) != r.Host.Name {
		r.Host = nil
	}
	if p := r.Proof; p != nil {
		for _, list := range [][]string{p.Cookies, p.Headers} {
			for i, name := range list {
				list[i] = e.hide.Hide(name)
			}
		}
	}
	return r
}

// way returns how the requests of a session travel.
func (e *engine) way(s *session) http.RoundTripper {
	if s.auth != nil && s.auth.scheme == signin.SchemeNTLM {
		return ntlmssp.Negotiator{RoundTripper: whole{way{e.single}}}
	}
	return way{e.shared}
}

// whole reads each answer before it returns it. NTLM has one connection, and
// its library sends the next message without having read the one before.
type whole struct{ next http.RoundTripper }

func (w whole) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := w.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// browse starts the browser.
func (e *engine) browse(ctx context.Context) error {
	// Until the job ends, and not only for the time to sign in: the picture
	// comes after it.
	life, end := context.WithCancel(context.WithoutCancel(ctx))
	e.close = end
	var err error
	if e.watcher, err = observe(life, way{e.shared}); err != nil {
		return err
	}
	e.browser, err = launch(ctx, e.watcher.listener.Addr())
	return err
}

// code returns a one-time code that was never used, and waits for the next
// one if it has to.
func (e *engine) code(ctx context.Context) (string, error) {
	t := e.cfg.Settings.TOTP
	if t == nil {
		return "", &failure{reason: ReasonPerson}
	}
	for {
		now := time.Now()
		n := t.Counter(now)
		// One from the future means that the clock was changed.
		if used := n <= e.used && e.used <= n+1; !used && t.Ends(n).Sub(now) > 3*time.Second {
			c, err := t.Code(signin.Secret(e.secret(signin.KindTOTPSeed)), n)
			if err != nil {
				return "", err
			}
			e.used = n
			e.hide.Add(c.Reveal())
			// Said before it is used, in case this does not get to its end.
			return c.Reveal(), e.write(Line{Code: n})
		}
		if err := sleep(ctx, time.Until(t.Ends(n))+200*time.Millisecond); err != nil {
			return "", err
		}
	}
}

func (e *engine) run(ctx context.Context) (*Result, error) {
	var out *outcome
	var err error
	switch e.cfg.Method {
	case signin.MethodPage:
		out, err = e.page(ctx)
	case signin.MethodScript:
		out, err = e.script(ctx)
	case signin.MethodRequest:
		out, err = e.request(ctx)
	case signin.MethodOAuth:
		out, err = e.oauth(ctx)
	case signin.MethodHTTP, signin.MethodToken, signin.MethodCertificate:
		out, err = e.carry(ctx)
	default:
		err = errors.New("unknown sign-in method")
	}
	if err != nil {
		return nil, err
	}
	e.enter(StepCheck)
	// Before anything else is read or shown, and again with what changes.
	e.remember(out.session)
	proof, err := e.verify(ctx, out)
	e.remember(out.session)
	if err != nil {
		return nil, err
	}
	e.leave(Done)
	r := &Result{Status: Passed, Step: StepCheck, Proof: proof}
	if ends := e.ends(out, proof); !ends.IsZero() {
		r.Ends = &ends
	}
	return r, nil
}

// remember hides what carries the session too.
func (e *engine) remember(s *session) {
	values := s.jar.every("")
	for _, h := range s.headers {
		values = append(values, h.value)
	}
	e.hideSession(values)
}

func (e *engine) hideSession(values []string) {
	for _, v := range values {
		e.hide.AddSession(v)
		// The page can show what is inside.
		if plain := strings.Trim(v, `"`); plain != v {
			e.hide.AddSession(plain)
		}
		if plain, err := url.PathUnescape(v); err == nil {
			e.hide.AddSession(plain)
		}
		if _, token, ok := strings.Cut(v, " "); ok {
			e.hide.AddSession(token)
		}
	}
}

// ends is when the session ends, as far as it says so.
func (e *engine) ends(out *outcome, p *Proof) time.Time {
	first := out.session.ends
	for _, name := range p.Cookies {
		if t := out.session.jar.end(name); t.After(time.Now()) && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first.UTC().Truncate(time.Second)
}

// verify looks for the difference that the session makes. Without one, it
// explains why with what the login left.
func (e *engine) verify(ctx context.Context, out *outcome) (*Proof, error) {
	c := e.newChecker(ctx, out)
	if out.asks && out.coded && out.message != "" {
		return nil, e.why(out, c) // the code was refused
	}
	try := func() (*Proof, error) {
		if check := e.cfg.Settings.Check; check != nil {
			return c.person(ctx, *check)
		}
		queue := slices.Concat(out.pages, []*url.URL{e.start})
		if out.last != nil {
			queue = append(queue, out.last.url)
			if out.last.ok() {
				queue = append(queue, e.pages(out.last)...)
			}
		}
		return c.find(ctx, queue)
	}
	p, err := try()
	if err != nil || p != nil {
		return p, err
	}
	// Also when nothing changed: the application may keep a token that it has
	// not used yet.
	if e.browser != nil && !out.form && !out.asks {
		if err := e.again(ctx, out); err != nil {
			return nil, err
		}
		c.s, c.seen, c.signedOut = out.session, map[string]bool{}, false
		if p, err = try(); err != nil || p != nil {
			return p, err
		}
	}
	if !c.answered && c.lost != nil {
		return nil, c.lost
	}
	return nil, e.why(out, c)
}

// why explains that there is no session.
func (e *engine) why(out *outcome, c *checker) error {
	var text string
	var d document
	if out.last != nil {
		d = read(out.last)
		text = d.text
	}
	form := out.form || d.form
	// A page of who has signed in can say that something failed too: its words
	// count only if there are signs of no session.
	message := out.message
	out.asks = out.asks || d.code && !form
	if message == "" && out.last != nil && (form || out.asks || !out.changed || c.signedOut) {
		message = e.complaint(out.last)
	}
	var sent *blockedError
	if e.watcher != nil {
		var page *blockedError
		if page, sent = e.watcher.refusal(); page != nil {
			return refusedBy(page)
		}
	}
	switch {
	case out.asks && out.coded, out.coded && codeRE.MatchString(message) && wrongRE.MatchString(message):
		e.back(StepCode)
		return &failure{reason: ReasonCode, detail: message}
	case out.asks:
		if e.cfg.Settings.Page != nil && len(e.cfg.Settings.Page.Steps) == 0 {
			e.step = StepCode
		}
		return &failure{reason: ReasonPerson, detail: message}
	case (out.captcha || d.captcha) && form:
		return &failure{reason: ReasonPerson, detail: "CAPTCHA"}
	case sent != nil && !wrongRE.MatchString(message):
		return refusedBy(sent)
	case form, wrongRE.MatchString(message):
		return &failure{reason: ReasonCredentials, detail: message}
	case personRE.MatchString(text):
		return &failure{reason: ReasonPerson, detail: e.sentence(out.last, personRE)}
	case slices.Contains([]signin.Method{signin.MethodHTTP, signin.MethodToken, signin.MethodCertificate}, e.cfg.Method) && c.signedOut:
		return &failure{reason: ReasonCredentials}
	case !out.changed, c.signedOut:
		return &failure{reason: ReasonNoSession}
	}
	if check := e.cfg.Settings.Check; check != nil {
		// The page did not show what the person said. Only that page was
		// asked for, so nothing is known of the others.
		return &failure{reason: ReasonCheck}
	}
	return &failure{reason: ReasonSame}
}

// back says that what failed is a step before, if the method has it.
func (e *engine) back(s Step) {
	if slices.Contains(Steps(e.cfg.Method, e.cfg.Settings), s) {
		e.step = s
	}
}
