package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/signin"
)

// script replays a login recorded with ZAP's browser extension. Its
// statements were checked when it was saved, and only drive the browser.
func (e *engine) script(ctx context.Context) (*outcome, error) {
	stored, err := signin.ReadScript(signin.Secret(e.secret(signin.KindScript)))
	if err != nil {
		return nil, err
	}
	// What it types may be a credential that is not in a mark.
	for _, st := range stored.Statements {
		if st.ElementType == "ZestClientElementSendKeys" && st.Value != nil {
			e.hide.Add(signin.Literals(*st.Value)...)
		}
	}
	for _, v := range stored.Values {
		e.hide.Add(signin.Literals(v)...)
	}
	if err := e.browse(ctx); err != nil {
		return nil, err
	}
	e.enter(StepScript)
	out := &outcome{before: e.watcher.jar.values(e.start)}
	p := &player{engine: e, values: stored.Values, windows: map[string]string{}, out: out}
	for i, st := range stored.Statements {
		e.index = &i
		if err := p.play(ctx, st); err != nil {
			return nil, e.stepError(err)
		}
	}
	e.index = nil
	return out, e.signedIn(ctx, out)
}

// player runs the statements of a script.
type player struct {
	*engine
	values map[string]string
	// windows are those of the browser by the names of the script.
	windows  map[string]string
	launched bool
	// window is where it is. Going to it again would leave the frame.
	window string
	out    *outcome
	code   string
}

// text replaces the marks of a statement: first those of the script, whose
// values can have the ones of the credentials.
func (p *player) text(ctx context.Context, s *string) (string, error) {
	if s == nil {
		return "", nil
	}
	const code = "{{code}}"
	uses := strings.Contains(*s, code)
	for name, v := range p.values {
		uses = uses || strings.Contains(v, code) && strings.Contains(*s, "{{"+name+"}}")
	}
	if uses {
		// One for each place where it is typed.
		c, err := p.engine.code(ctx)
		if err != nil {
			return "", err
		}
		p.code, p.out.coded = c, true
	}
	mark := p.mark(p.code)
	return signin.Fill(*s, func(m string) (string, bool) {
		if v, ok := mark(m); ok {
			return v, true
		}
		v, ok := p.values[m]
		return signin.Fill(v, mark), ok
	}), nil
}

func milliseconds(n *int) time.Duration {
	if n == nil {
		return 0
	}
	return time.Duration(*n) * time.Millisecond
}

func (p *player) play(ctx context.Context, st signin.Statement) error {
	b := p.browser
	switch st.ElementType {
	case "ZestComment", "ZestClientWindowResize":
		return nil // the size of the window is always the same
	case "ZestActionSleep":
		return sleep(ctx, milliseconds(st.Milliseconds))
	case "ZestClientLaunch":
		if p.launched {
			var w struct{ Handle string }
			if err := b.call(ctx, http.MethodPost, "/window/new", map[string]string{"type": "tab"}, &w); err != nil {
				return err
			}
			if err := p.to(ctx, w.Handle); err != nil {
				return err
			}
		}
		p.launched = true
		var handle string
		if err := b.call(ctx, http.MethodGet, "/window", nil, &handle); err != nil {
			return err
		}
		p.windows[*st.WindowHandle], p.window = handle, handle
		return p.visit(ctx, *st.URL)
	}
	if st.ElementType == "ZestClientWindowHandle" {
		return p.name(ctx, st)
	}
	handle, ok := p.windows[value(st.WindowHandle)]
	if !ok {
		return &failure{reason: ReasonField}
	}
	if handle != p.window {
		if err := p.to(ctx, handle); err != nil {
			return err
		}
	}
	switch st.ElementType {
	case "ZestClientWindowOpenUrl":
		return p.visit(ctx, *st.URL)
	case "ZestClientWindowClose":
		if st.SleepInSeconds != nil {
			if err := sleep(ctx, time.Duration(*st.SleepInSeconds)*time.Second); err != nil {
				return err
			}
		}
		// The last one stays: it has the session.
		if len(p.windows) > 1 {
			delete(p.windows, *st.WindowHandle)
			p.window = ""
			if err := b.call(ctx, http.MethodDelete, "/window", nil, nil); err != nil {
				return err
			}
			for _, other := range p.windows {
				return p.to(ctx, other)
			}
		}
		return nil
	case "ZestClientSwitchToFrame":
		return p.toFrame(ctx, st)
	}
	return p.element(ctx, st)
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (p *player) to(ctx context.Context, handle string) error {
	p.window = ""
	if err := p.browser.call(ctx, http.MethodPost, "/window", map[string]string{"handle": handle}, nil); err != nil {
		return err
	}
	p.window = handle
	return nil
}

// name gives a name to the window that has a URL, such as one that a click
// opened.
func (p *player) name(ctx context.Context, st signin.Statement) error {
	want, err := p.text(ctx, st.URL)
	if err != nil {
		return err
	}
	is := func(u string) bool { return u == want }
	if st.Regex != nil && *st.Regex {
		re, err := regexp.Compile(want)
		if err != nil {
			return &failure{reason: ReasonField, detail: "invalid expression"}
		}
		is = re.MatchString
	}
	for end := time.Now().Add(fieldTimeout); time.Now().Before(end); {
		var handles []string
		if err := p.browser.call(ctx, http.MethodGet, "/window/handles", nil, &handles); err != nil {
			return err
		}
		for _, h := range handles {
			if err := p.to(ctx, h); err != nil {
				continue
			}
			if u, err := p.browser.url(ctx); err == nil && is(u) {
				p.windows[*st.WindowHandle] = h
				return nil
			}
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return err
		}
	}
	return &failure{reason: ReasonField}
}

func (p *player) toFrame(ctx context.Context, st signin.Statement) error {
	b := p.browser
	switch {
	case st.Parent != nil && *st.Parent:
		return b.call(ctx, http.MethodPost, "/frame/parent", nil, nil)
	case value(st.FrameName) != "":
		quoted := cssString(*st.FrameName)
		el, err := p.waitFor(ctx, "css selector", `iframe[name=`+quoted+`], iframe[id=`+quoted+`]`, nil, fieldTimeout, false)
		if err != nil {
			return err
		}
		return b.frame(ctx, el)
	case st.FrameIndex != nil && *st.FrameIndex >= 0:
		for end := time.Now().Add(fieldTimeout); ; {
			err := b.frame(ctx, *st.FrameIndex)
			if !isCode(err, "no such frame") || time.Now().After(end) {
				return err
			}
			if err := sleep(ctx, pollEvery); err != nil {
				return err
			}
		}
	}
	return b.frame(ctx, nil)
}

// cssString writes a text as CSS does.
func cssString(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < ' ' || r == 0x7f:
			_, _ = fmt.Fprintf(&b, `\%x `, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String() + `"`
}

// strategies are how WebDriver finds what the script says.
func strategy(kind, v string) (using, selector string) {
	switch kind {
	case "id":
		return "css selector", "[id=" + cssString(v) + "]"
	case "name":
		return "css selector", "[name=" + cssString(v) + "]"
	case "className":
		return "css selector", "[class~=" + cssString(v) + "]"
	case "linkText":
		return "link text", v
	case "partialLinkText":
		return "partial link text", v
	case "tagName":
		return "tag name", v
	case "xpath":
		return "xpath", v
	}
	return "css selector", v
}

func (p *player) element(ctx context.Context, st signin.Statement) error {
	b := p.browser
	selector, err := p.text(ctx, st.Element)
	if err != nil {
		return err
	}
	using, selector := strategy(value(st.Type), selector)
	var path []string
	if st.ShadowPath != nil {
		path = *st.ShadowPath
	}
	el, err := p.waitFor(ctx, using, selector, path, max(milliseconds(st.WaitForMsec), 5*time.Second), false)
	if err != nil {
		return err
	}
	switch st.ElementType {
	case "ZestClientElementSendKeys":
		text, err := p.text(ctx, st.Value)
		if err != nil {
			return err
		}
		if err := b.keys(ctx, el, text); err != nil {
			if errors.Is(err, errFile) {
				return &failure{reason: ReasonField}
			}
			return err
		}
		// The user name alone is not one.
		p.secretTyped = p.secretTyped || p.hide.Hide(text) != text
		return nil
	case "ZestClientElementClear":
		return b.clear(ctx, el)
	case "ZestClientElementClick":
		p.sending()
		err := b.click(ctx, el)
		if isCode(err, "stale element reference") {
			// The page wrote it again before the click.
			if el, err = p.waitFor(ctx, using, selector, path, 5*time.Second, false); err != nil {
				return err
			}
			err = b.click(ctx, el)
		}
		p.watcher.touch()
		if err := wentOn(err); err != nil {
			return err
		}
		return p.settle(ctx)
	case "ZestClientElementSubmit":
		p.sending()
		if err := b.run(ctx, `const f = arguments[0].form || arguments[0].closest("form"); if (f) f.requestSubmit();`, nil, el); wentOn(err) != nil {
			return err
		}
		p.watcher.touch()
		return p.settle(ctx)
	case "ZestClientElementMouseOver":
		return b.call(ctx, http.MethodPost, "/actions", map[string]any{"actions": []any{map[string]any{
			"type": "pointer", "id": "mouse", "actions": []any{map[string]any{"type": "pointerMove", "duration": 0, "x": 0, "y": 0, "origin": el}},
		}}}, nil)
	case "ZestClientElementScrollTo":
		return b.run(ctx, `arguments[0].scrollIntoView()`, nil, el)
	case "ZestClientElementScroll":
		x, y := 0, 0
		if st.X != nil {
			x = *st.X
		}
		if st.Y != nil {
			y = *st.Y
		}
		return b.run(ctx, `arguments[0].scrollBy(arguments[1], arguments[2])`, nil, el, x, y)
	}
	return errors.New("unknown statement") // they were checked when saved
}
