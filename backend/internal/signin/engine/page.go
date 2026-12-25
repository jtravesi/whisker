package engine

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/signin"
)

//go:embed look.js
var lookScript string

const (
	fieldTimeout = 15 * time.Second
	settleTime   = 700 * time.Millisecond
	pollEvery    = 200 * time.Millisecond
	maxFrames    = 5
	// maxContinue is how many pages that only have a button to go on, such as
	// "Stay signed in?", are accepted after the login.
	maxContinue = 3
)

// view is what look.js finds.
type view struct {
	User     element   `json:"user"`
	Password element   `json:"password"`
	Codes    []element `json:"codes"`
	Submit   element   `json:"submit"`
	Captcha  bool      `json:"captcha"`
	// Label tells the password field from others.
	Label string `json:"label"`
	// Messages are the errors and alerts that it shows, and Message the first
	// one that was not there before.
	Messages []string `json:"messages"`
	Message  string   `json:"-"`
	Ready    bool     `json:"ready"`
}

func (v view) fields() bool { return v.User != nil || v.Password != nil || len(v.Codes) > 0 }

// look finds the fields of the page, or of one of its frames, where it stays.
func (e *engine) look(ctx context.Context) (view, error) {
	b := e.browser
	var top view
	for i := -1; i < maxFrames; i++ {
		if err := b.frame(ctx, nil); err != nil {
			return view{}, err
		}
		if i >= 0 {
			if err := b.frame(ctx, i); err != nil {
				if ctx.Err() != nil {
					return view{}, ctx.Err()
				}
				break // no more frames
			}
		}
		var v view
		if err := b.run(ctx, lookScript, &v, e.typed); err != nil {
			if i >= 0 && ctx.Err() == nil {
				continue
			}
			return view{}, err
		}
		for _, m := range v.Messages {
			if !slices.Contains(e.shown, m) {
				v.Message = m
				break
			}
		}
		if v.fields() {
			return v, nil
		}
		if i < 0 {
			top = v
		}
		top.Captcha = top.Captcha || v.Captcha
	}
	return top, b.frame(ctx, nil)
}

// watch looks at the page until done says so, or for the time it has. The
// page may be changing meanwhile, which is not an error.
func (e *engine) watch(ctx context.Context, limit time.Duration, done func(view) bool) (view, bool, error) {
	end := time.Now().Add(limit)
	var last view
	for {
		v, err := e.look(ctx)
		switch {
		case ctx.Err() != nil:
			return last, false, ctx.Err()
		case err == nil:
			last = v
			if done(v) {
				return v, true, nil
			}
		case !errors.As(err, new(*driverError)):
			return last, false, err
		}
		if time.Now().After(end) {
			return last, false, nil
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return last, false, err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// settle waits until the page asks for nothing else.
func (e *engine) settle(ctx context.Context) error {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
		if e.watcher.still(settleTime) {
			return nil
		}
	}
	return nil
}

// visit opens a page in the browser, and explains why it could not.
func (e *engine) visit(ctx context.Context, raw string) error {
	u, err := parse(raw)
	if err != nil {
		return err
	}
	e.watcher.opening()
	err = e.browser.open(ctx, raw)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	v := e.watcher.opened()
	var blocked *blockedError
	switch {
	case errors.As(v.err, &blocked):
		return refusedBy(blocked)
	case v.err != nil:
		return &failure{reason: ReasonPage, url: clean(v.url)}
	case isCode(err, "timeout") && v.url != nil:
		return nil // something of the page takes long, but the page is there
	case err != nil:
		var d *driverError
		if !errors.As(err, &d) {
			return err
		}
		return &failure{reason: ReasonPage, url: clean(u)}
	case v.status >= 400 && v.status != http.StatusUnauthorized && v.status != http.StatusForbidden:
		return &failure{reason: ReasonPage, url: clean(v.url), detail: strconv.Itoa(v.status)}
	}
	return nil
}

// page signs in with a login page.
func (e *engine) page(ctx context.Context) (*outcome, error) {
	p := e.cfg.Settings.Page
	if err := e.browse(ctx); err != nil {
		return nil, err
	}
	e.enter(StepOpen)
	if err := e.visit(ctx, p.URL); err != nil {
		return nil, err
	}
	out := &outcome{before: e.watcher.jar.values(e.start)}
	var err error
	if len(p.Steps) > 0 {
		err = e.steps(ctx, out)
	} else {
		err = e.fields(ctx, out)
	}
	if err != nil {
		return nil, err
	}
	return out, e.signedIn(ctx, out)
}

// fields finds the fields by itself, on one page or on several.
func (e *engine) fields(ctx context.Context, out *outcome) error {
	v, ok, err := e.watch(ctx, fieldTimeout, func(v view) bool { return v.User != nil || v.Password != nil })
	if err != nil {
		return err
	}
	e.enter(StepUsername)
	if !ok {
		return e.missing(v, out)
	}
	if v.User != nil {
		if err := e.typeIn(ctx, v.User, e.cfg.Settings.Username); err != nil {
			return err
		}
	}
	if v.Password == nil {
		e.shown = v.Messages
		e.watcher.reset()
		if err := e.submit(ctx, v); err != nil {
			return err
		}
		v, ok, err = e.watch(ctx, fieldTimeout, func(v view) bool {
			return v.Password != nil || v.User != nil && v.Message != "" && e.watcher.still(settleTime)
		})
		if err != nil {
			return err
		}
		if ok && v.Password == nil {
			return &failure{reason: ReasonCredentials, detail: e.say(v.Message)}
		}
		e.enter(StepPassword)
		if !ok {
			return e.missing(v, out)
		}
	} else {
		e.enter(StepPassword)
	}
	if err := e.typeIn(ctx, v.Password, e.secret(signin.KindPassword)); err != nil {
		return err
	}
	out.captcha = v.Captcha
	// Some ask for everything at once.
	if e.cfg.Settings.TOTP != nil && len(v.Codes) > 0 {
		e.enter(StepCode)
		if err := e.typeCode(ctx, v.Codes, out); err != nil {
			return err
		}
	}
	e.shown = v.Messages
	e.watcher.reset()
	if err := e.submit(ctx, v); err != nil {
		return err
	}
	e.typed = v.Label
	if v, err = e.after(ctx, func(v view) bool { return v.Password != nil }); err != nil {
		return err
	}
	if len(v.Codes) > 0 && v.Password == nil && !out.coded {
		if e.cfg.Settings.TOTP == nil {
			return nil // unless it is a field of who has already signed in
		}
		e.enter(StepCode)
		e.shown = v.Messages
		if err := e.typeCode(ctx, v.Codes, out); err != nil {
			return err
		}
		// Many go on by themselves with the last digit. Sending it again would
		// be another attempt.
		if err := e.settle(ctx); err != nil {
			return err
		}
		if v, err = e.look(ctx); err == nil && len(v.Codes) > 0 && v.Message == "" && !e.watcher.sentCode() {
			if err := e.submit(ctx, v); err != nil {
				return err
			}
		}
		if _, err = e.after(ctx, func(v view) bool { return len(v.Codes) > 0 }); err != nil {
			return err
		}
	}
	return nil
}

// after waits for what follows a form: until it is not there any more, or it
// is still there and says something, and nothing moves.
func (e *engine) after(ctx context.Context, still func(view) bool) (view, error) {
	begin := time.Now()
	v, _, err := e.watch(ctx, fieldTimeout, func(v view) bool {
		if !v.Ready || !e.watcher.still(settleTime) {
			return false
		}
		return !still(v) || v.Message != "" || time.Since(begin) > 5*time.Second
	})
	return v, err
}

// missing explains that a field is not in the page.
func (e *engine) missing(v view, out *outcome) error {
	page, sent := e.watcher.refusal()
	if page != nil {
		return refusedBy(page)
	}
	if v.Captcha || out.captcha || e.watcher.captcha() {
		return &failure{reason: ReasonPerson, detail: "CAPTCHA"}
	}
	if sent != nil {
		return refusedBy(sent)
	}
	return &failure{reason: ReasonField, detail: e.say(v.Message)}
}

func (e *engine) typeIn(ctx context.Context, el element, text string) error {
	_ = e.browser.clear(ctx, el)
	if err := e.browser.keys(ctx, el, text); err != nil {
		var d *driverError
		if errors.Is(err, errFile) || errors.As(err, &d) {
			return &failure{reason: ReasonField}
		}
		return err
	}
	return nil
}

func (e *engine) typeCode(ctx context.Context, boxes []element, out *outcome) error {
	code, err := e.code(ctx)
	if err != nil {
		return err
	}
	out.coded = true
	e.watcher.expect(code)
	if len(boxes) < len(code) {
		return e.typeIn(ctx, boxes[0], code)
	}
	for i, digit := range code {
		if err := e.typeIn(ctx, boxes[i], string(digit)); err != nil {
			return err
		}
	}
	return nil
}

// submit presses the button of the form, or Enter when there is none.
func (e *engine) submit(ctx context.Context, v view) error {
	defer e.watcher.touch()
	// Many pages turn it on when there is something typed: look again.
	now, _, err := e.watch(ctx, time.Second, func(v view) bool { return v.Submit != nil })
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && now.Submit != nil {
		v.Submit = now.Submit
	}
	if v.Submit != nil {
		err = e.browser.click(ctx, v.Submit)
	} else {
		err = e.browser.press(ctx)
	}
	if isCode(err, "stale element reference", "no such element") {
		// The page wrote it again before the click.
		if now, ok, _ := e.watch(ctx, time.Second, func(v view) bool { return v.Submit != nil }); ok {
			err = e.browser.click(ctx, now.Submit)
		}
	}
	if isCode(err, "stale element reference", "no such element") {
		return nil
	}
	return wentOn(err)
}

// wentOn forgets the errors that mean that a click worked, and the page is
// already another one or takes long.
func wentOn(err error) error {
	if isCode(err, "timeout", "no such window") {
		return nil
	}
	return err
}

// sending is said before what may send the credentials. What the application
// asked for until then does not matter, but it does if there are none on the
// way: that is somebody who has already signed in.
func (e *engine) sending() {
	if e.secretTyped {
		e.secretTyped = false
		e.watcher.reset()
	}
}

// steps does what a person wrote.
func (e *engine) steps(ctx context.Context, out *outcome) error {
	e.enter(StepActions)
	var values []string
	if raw := e.secret(signin.KindStepValues); raw != "" {
		values = decodeList(raw)
	}
	for i, s := range e.cfg.Settings.Page.Steps {
		e.index = &i
		var text string
		switch s.Action {
		case signin.ActionWait:
			if err := sleep(ctx, time.Duration(s.Seconds)*time.Second); err != nil {
				return err
			}
			continue
		case signin.ActionEnter:
			e.sending()
			if err := wentOn(e.browser.press(ctx)); err != nil {
				return e.stepError(err)
			}
			if err := e.settle(ctx); err != nil {
				return err
			}
			continue
		case signin.ActionUsername:
			text = e.cfg.Settings.Username
		case signin.ActionPassword:
			text = e.secret(signin.KindPassword)
		case signin.ActionValue:
			if len(values) == 0 {
				return errors.New("a step has no value")
			}
			text, values = values[0], values[1:]
		}
		using := "css selector"
		if strings.HasPrefix(s.Selector, "/") {
			using = "xpath"
		}
		el, err := e.waitFor(ctx, using, s.Selector, nil, fieldTimeout, true)
		if err != nil {
			return err
		}
		if s.Action == signin.ActionClick {
			e.sending()
			err := e.browser.click(ctx, el)
			if isCode(err, "stale element reference") {
				// The page wrote it again before the click.
				if el, err = e.waitFor(ctx, using, s.Selector, nil, fieldTimeout, true); err != nil {
					return err
				}
				err = e.browser.click(ctx, el)
			}
			e.watcher.touch()
			if err := wentOn(err); err != nil {
				return e.stepError(err)
			}
			if err := e.settle(ctx); err != nil {
				return err
			}
			continue
		}
		if s.Action == signin.ActionCode {
			// Made now, so that it is still good.
			if text, err = e.code(ctx); err != nil {
				return err
			}
			out.coded = true
		}
		if err := e.typeIn(ctx, el, text); err != nil {
			return err
		}
		e.secretTyped = e.secretTyped || s.Action != signin.ActionUsername
	}
	e.index = nil
	return nil
}

func (e *engine) stepError(err error) error {
	var d *driverError
	if errors.As(err, &d) {
		return &failure{reason: ReasonField}
	}
	return err
}

// waitFor waits for an element. With frames, it also looks in those of the
// page.
func (e *engine) waitFor(ctx context.Context, using, value string, path []string, limit time.Duration, frames bool) (element, error) {
	b := e.browser
	end := time.Now().Add(limit)
	once := func() (element, error) {
		root := ""
		for _, host := range path {
			hosts, err := b.find(ctx, "css selector", host, root)
			if err != nil || len(hosts) == 0 {
				return nil, err
			}
			if root, err = b.shadow(ctx, hosts[0]); err != nil {
				return nil, err
			}
		}
		found, err := b.find(ctx, using, value, root)
		if err != nil {
			return nil, err
		}
		for _, el := range found {
			var shown bool
			if err := b.call(ctx, http.MethodGet, "/element/"+el.id()+"/displayed", nil, &shown); err == nil && shown {
				return el, nil
			}
		}
		return nil, nil
	}
	for {
		for i := -1; i < maxFrames; i++ {
			if frames {
				if err := b.frame(ctx, nil); err != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if i >= 0 && b.frame(ctx, i) != nil {
					break
				}
			}
			el, err := once()
			var d *driverError
			switch {
			case el != nil:
				return el, nil
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case isCode(err, "invalid selector"):
				return nil, &failure{reason: ReasonField, detail: "invalid selector"}
			case isCode(err, "no such window") && !frames:
				// The frame where it was is gone, and the page is there.
				_ = b.frame(ctx, nil)
			case err != nil && !errors.As(err, &d):
				return nil, err
			}
			if !frames {
				break
			}
		}
		if time.Now().After(end) {
			if b, _ := e.watcher.refusal(); b != nil {
				return nil, refusedBy(b)
			}
			return nil, &failure{reason: ReasonField}
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return nil, err
		}
	}
}

// signedIn reads what the browser has after the login.
func (e *engine) signedIn(ctx context.Context, out *outcome) error {
	if err := e.settle(ctx); err != nil {
		return err
	}
	for range maxContinue {
		now, err := e.current(ctx)
		if err != nil || e.allowed(now) {
			break
		}
		v, err := e.look(ctx)
		if err != nil || v.fields() || v.Submit == nil {
			break
		}
		if err := e.submit(ctx, v); err != nil {
			return err
		}
		if err := e.settle(ctx); err != nil {
			return err
		}
	}
	v, err := e.look(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v = view{}
	}
	out.message, out.captcha = e.say(v.Message), out.captcha || v.Captcha || e.watcher.captcha()
	out.form, out.asks = v.Password != nil, len(v.Codes) > 0 && v.Password == nil
	if now, err := e.current(ctx); err == nil {
		var source string
		_ = e.browser.frame(ctx, nil)
		_ = e.browser.call(ctx, http.MethodGet, "/source", nil, &source)
		out.last = &answer{url: now, status: http.StatusOK, header: http.Header{"Content-Type": {"text/html"}}, body: []byte(source)}
		e.keepCookies(ctx, now)
		if e.allowed(now) {
			out.pages = append(out.pages, now)
		}
	}
	s, pages := e.watcher.session(e.cfg.Scope.Hosts)
	out.session, out.pages = s, slices.Concat(out.pages, pages)
	out.changed = len(s.headers) > 0 || differ(out.before, s.jar.values(e.start))
	return ctx.Err()
}

// again opens the start page signed in: many applications only ask for what
// needs a session then.
func (e *engine) again(ctx context.Context, out *outcome) error {
	// What matters to a person is where the login ended.
	e.snap(ctx)
	known := len(out.pages)
	_ = e.browser.open(ctx, e.cfg.StartURL)
	if err := e.settle(ctx); err != nil {
		return err
	}
	if now, err := e.current(ctx); err == nil {
		e.keepCookies(ctx, now)
	}
	s, pages := e.watcher.session(e.cfg.Scope.Hosts)
	out.session = s
	e.remember(s)
	for _, p := range pages {
		if !slices.ContainsFunc(out.pages[:known], func(o *url.URL) bool { return o.String() == p.String() }) {
			out.pages = append(out.pages, p)
		}
	}
	out.changed = out.changed || len(s.headers) > 0
	return nil
}

func (e *engine) current(ctx context.Context) (*url.URL, error) {
	raw, err := e.browser.url(ctx)
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

// keepCookies adds those that a script set and no request has sent yet, and
// when the others end.
func (e *engine) keepCookies(ctx context.Context, u *url.URL) {
	list, err := e.browser.cookies(ctx)
	if err != nil {
		return
	}
	known := e.watcher.jar.values(u)
	for _, c := range list {
		if v, ok := known[c.Name]; ok && v == c.Value {
			e.watcher.jar.until(c)
		} else {
			e.watcher.jar.SetCookies(u, []*http.Cookie{c})
		}
	}
}

// snap keeps a picture of the page, unless a credential can be read in it,
// and its address. The first one stays.
func (e *engine) snap(ctx context.Context) {
	if e.browser == nil || e.ended != "" {
		return
	}
	u, err := e.current(ctx)
	if err != nil {
		return
	}
	e.ended = clean(u)
	e.hideSession(e.watcher.values())
	if e.reveals(ctx) {
		return
	}
	b, err := e.browser.screenshot(ctx)
	// It may have changed meanwhile.
	if err == nil && !e.reveals(ctx) && len(b) <= maxPicture {
		e.picture = b
	}
}

const maxPicture = 4 << 20

// maxRevealed is how many frames are read before a picture.
const maxRevealed = 20

// reveals says whether the page, or one of its frames, shows a credential as
// text. When it cannot tell, it says yes.
func (e *engine) reveals(ctx context.Context) bool {
	b, frames := e.browser, 0
	var here func() bool
	here = func() bool {
		var texts []string
		if err := b.run(ctx, revealScript, &texts); err != nil {
			return true
		}
		for _, t := range texts {
			if e.hide.Hide(t) != t {
				return true
			}
		}
		for i := 0; ; i++ {
			err := b.frame(ctx, i)
			if isCode(err, "no such frame") {
				return false
			}
			if frames++; err != nil || frames > maxRevealed || here() {
				return true
			}
			if b.call(ctx, http.MethodPost, "/frame/parent", nil, nil) != nil {
				return true
			}
		}
	}
	if b.frame(ctx, nil) != nil {
		return true
	}
	found := here()
	_ = b.frame(ctx, nil)
	return found
}

// revealScript fails when there is too much to read.
const revealScript = `
const roots = [document];
for (let i = 0; i < roots.length && roots.length < 200; i++)
  for (const e of roots[i].querySelectorAll("*")) if (e.shadowRoot) roots.push(e.shadowRoot);
const out = [];
for (const r of roots) {
  out.push((r.body || r).innerText || r.textContent || "");
  for (const e of r.querySelectorAll("input, textarea, select")) if (e.type !== "password" && e.type !== "hidden") out.push(e.value || "", e.placeholder || "");
}
if (roots.length >= 200 || out.join("").length > 1000000) throw new Error("too much");
return out;`
