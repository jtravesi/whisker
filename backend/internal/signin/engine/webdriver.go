package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	geckodriver    = "/usr/local/bin/geckodriver"
	browserTimeout = 45 * time.Second
	maxDriver      = 32 << 20
)

// browser drives a headless Firefox through its driver (WebDriver, W3C).
type browser struct {
	base string
	http *http.Client
	stop func()
}

// elementKey is how WebDriver writes an element in JSON.
const elementKey = "element-6066-11e4-a52e-4f735466cecf"

const shadowKey = "shadow-6066-11e4-a52e-4f735466cecf"

type element map[string]string

// id is part of the driver's addresses. look.js runs in the page, which could
// change what it returns.
func (e element) id() string { return safeID(e[elementKey]) }

func safeID(id string) string {
	if len(id) > 200 || strings.ContainsFunc(id, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	}) {
		return "none"
	}
	return id
}

// driverError is an error of WebDriver, such as "no such element". Its
// message is left out: it can have a part of the page or of a selector.
type driverError struct{ code string }

func (e *driverError) Error() string { return "webdriver: " + e.code }

func isCode(err error, codes ...string) bool {
	var d *driverError
	if !errors.As(err, &d) {
		return false
	}
	for _, c := range codes {
		if d.code == c {
			return true
		}
	}
	return false
}

// launch starts Firefox. All that it asks for goes to the observer.
func launch(ctx context.Context, proxy net.Addr) (*browser, error) {
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	// A browser that crashes would fill /tmp with its memory.
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return nil, err
	}
	cmd := exec.Command(geckodriver, "--host", "127.0.0.1", "--port", strconv.Itoa(port), "--log", "fatal") //nolint:gosec,noctx // fixed program; stop ends it
	cmd.Dir = os.TempDir()
	cmd.Env = []string{
		"HOME=" + os.TempDir(), "TMPDIR=" + os.TempDir(), "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
		// See internal/zap/driver: without it, Firefox asks Mozilla for its
		// settings.
		"MOZ_REMOTE_SETTINGS_DEVTOOLS=1",
	}
	// A group of its own, to end Firefox too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the browser's driver: %w", err)
	}
	b := &browser{
		base: "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), http: &http.Client{Transport: &http.Transport{Proxy: nil}},
		stop: func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		},
	}
	for {
		var status struct{ Ready bool }
		if err := b.call(ctx, http.MethodGet, "/status", nil, &status); err == nil && status.Ready {
			break
		}
		select {
		case <-ctx.Done():
			b.stop()
			return nil, errors.New("the browser's driver does not answer")
		case <-time.After(50 * time.Millisecond):
		}
	}
	var session struct {
		SessionID string `json:"sessionId"`
	}
	type object = map[string]any
	err = b.call(ctx, http.MethodPost, "/session", object{"capabilities": object{"alwaysMatch": object{
		"browserName": "firefox",
		// The certificates are the observer's. The gateway checks the real ones.
		"acceptInsecureCerts":     true,
		"unhandledPromptBehavior": "dismiss",
		"timeouts":                object{"script": 10_000, "pageLoad": pageTimeout.Milliseconds(), "implicit": 0},
		"proxy": object{
			"proxyType": "manual", "httpProxy": proxy.String(), "sslProxy": proxy.String(),
		},
		"moz:firefoxOptions": object{
			"args": []string{"-headless", "--width=1280", "--height=900"},
			"prefs": object{
				"network.proxy.allow_hijacking_localhost": true, "network.proxy.no_proxies_on": "",
				"network.proxy.failover_direct": false, "network.trr.mode": 5, "network.dns.disablePrefetch": true,
				"network.captive-portal-service.enabled": false, "network.connectivity-service.enabled": false,
				"media.peerconnection.enabled": false, "signon.rememberSignons": false, "signon.autofillForms": false,
				"browser.download.folderList": 2, "browser.download.dir": os.DevNull, "pdfjs.disabled": true,
				"intl.accept_languages": "en-US, en", "dom.webnotifications.enabled": false,
			},
		},
	}}}, &session)
	if err != nil || session.SessionID == "" {
		b.stop()
		return nil, fmt.Errorf("start the browser: %w", err)
	}
	b.base += "/session/" + session.SessionID
	return b, nil
}

// call sends a command, and reads its value into out.
func (b *browser) call(ctx context.Context, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	var body io.Reader
	if method == http.MethodPost {
		if in == nil {
			in = struct{}{}
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return errors.New("webdriver: invalid command")
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("webdriver: no answer")
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct{ Value json.RawMessage }
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDriver)).Decode(&answer); err != nil {
		return errors.New("webdriver: unexpected answer")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(answer.Value, &e)
		return &driverError{code: e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer.Value, out); err != nil {
		return errors.New("webdriver: unexpected answer")
	}
	return nil
}

func (b *browser) open(ctx context.Context, url string) error {
	return b.call(ctx, http.MethodPost, "/url", map[string]string{"url": url}, nil)
}

func (b *browser) url(ctx context.Context) (string, error) {
	var out string
	return out, b.call(ctx, http.MethodGet, "/url", nil, &out)
}

// run runs a function of JavaScript in the page.
func (b *browser) run(ctx context.Context, script string, out any, args ...any) error {
	if args == nil {
		args = []any{}
	}
	return b.call(ctx, http.MethodPost, "/execute/sync", map[string]any{"script": script, "args": args}, out)
}

// find returns the elements of a selector, inside root if there is one: an
// element or a shadow root.
func (b *browser) find(ctx context.Context, using, value, root string) ([]element, error) {
	var out []element
	err := b.call(ctx, http.MethodPost, root+"/elements", map[string]string{"using": using, "value": value}, &out)
	return out, err
}

func (b *browser) shadow(ctx context.Context, el element) (string, error) {
	var out map[string]string
	if err := b.call(ctx, http.MethodGet, "/element/"+el.id()+"/shadow", nil, &out); err != nil {
		return "", err
	}
	return "/shadow/" + safeID(out[shadowKey]), nil
}

func (b *browser) click(ctx context.Context, el element) error {
	err := b.call(ctx, http.MethodPost, "/element/"+el.id()+"/click", nil, nil)
	if isCode(err, "element click intercepted", "element not interactable") {
		// Under a banner about cookies, for example.
		return b.run(ctx, "arguments[0].click()", nil, el)
	}
	return err
}

// errFile: nothing is typed in a field for files, which would send one of
// the container's.
var errFile = errors.New("a field for files")

// keys types a text in a field.
func (b *browser) keys(ctx context.Context, el element, text string) error {
	var file bool
	if err := b.run(ctx, `const e = arguments[0]; return e instanceof HTMLInputElement && e.type === "file"`, &file, el); err != nil {
		return err
	}
	if file {
		return errFile
	}
	return b.call(ctx, http.MethodPost, "/element/"+el.id()+"/value", map[string]string{"text": text}, nil)
}

func (b *browser) clear(ctx context.Context, el element) error {
	return b.call(ctx, http.MethodPost, "/element/"+el.id()+"/clear", nil, nil)
}

const keyEnter = "\uE007"

// press presses Enter on what has the focus.
func (b *browser) press(ctx context.Context) error {
	return b.call(ctx, http.MethodPost, "/actions", map[string]any{"actions": []any{map[string]any{
		"type": "key", "id": "keyboard", "actions": []map[string]string{{"type": "keyDown", "value": keyEnter}, {"type": "keyUp", "value": keyEnter}},
	}}}, nil)
}

// frame goes into a frame, by its number or its element, or back to the page
// when it is nil.
func (b *browser) frame(ctx context.Context, id any) error {
	return b.call(ctx, http.MethodPost, "/frame", map[string]any{"id": id}, nil)
}

func (b *browser) screenshot(ctx context.Context) ([]byte, error) {
	var out string
	if err := b.call(ctx, http.MethodGet, "/screenshot", nil, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(out))
}

// cookies returns those of the page that is open.
func (b *browser) cookies(ctx context.Context) ([]*http.Cookie, error) {
	var list []struct {
		Name, Value, Path string
		Expiry            int64
	}
	if err := b.call(ctx, http.MethodGet, "/cookie", nil, &list); err != nil {
		return nil, err
	}
	out := make([]*http.Cookie, 0, len(list))
	for _, c := range list {
		k := &http.Cookie{Name: c.Name, Value: c.Value, Path: c.Path} //nolint:gosec // G124: for a jar, not for an answer
		if c.Expiry > 0 {
			k.Expires = time.Unix(c.Expiry, 0)
		}
		out = append(out, k)
	}
	return out, nil
}
