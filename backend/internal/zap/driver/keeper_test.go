package driver

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

// members is an application that stands behind the gateway's socket. Each
// login leaves another session, and ends the one before.
type members struct {
	refuse, down atomic.Bool
	logins       atomic.Int64
	live         atomic.Int64
}

func (m *members) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/login":
		if m.refuse.Load() || r.PostFormValue("password") != "right password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := m.logins.Add(1)
		m.live.Store(n)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("session-number-%d", n), Path: "/"})
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	case r.URL.Path == "/login":
		_, _ = w.Write([]byte(`<input type="password">`))
	case m.down.Load() && r.URL.Path != "/orders":
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		if c, err := r.Cookie("sid"); err != nil || m.live.Load() == 0 || c.Value != fmt.Sprintf("session-number-%d", m.live.Load()) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("Hello, bob"))
	}
}

// signedIn is newJob for a gray box scan of that application.
func signedIn(t *testing.T, f *fakeZAP, app http.Handler) (*job, *bytes.Buffer) {
	t.Helper()
	dir, err := os.MkdirTemp("", "driver") // t.TempDir can be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(app)
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)

	cfg := config(true)
	j, out := newJob(t, f, cfg)
	j.keeper, err = engine.Keep(t.Context(), engine.Config{
		Method: signin.MethodRequest, StartURL: cfg.StartURL, Seconds: 60, Scope: scopeOf(cfg),
		Settings: signin.Settings{Username: "bob", Request: &signin.Request{
			HTTPMethod: "POST", URL: "http://a.example/login", Body: "user={{username}}&password={{password}}",
		}},
	}, engine.Credentials{signin.KindPassword: "right password"}, socket, engine.Options{
		Full: true,
		Say:  func(s engine.Session) { _ = j.out.line(report.Line{Session: &s}) },
		Code: func(int64) error { return nil },
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	j.lost = j.keeper.Lost()
	return j, out
}

func TestSignedInScan(t *testing.T) {
	f := newFake()
	sent := time.Now()
	f.answers["core/view/alerts"] = always(`{"alerts":[
		{"pluginId":"40012","messageId":"1","method":"GET","url":"http://a.example/orders;sid=session-number-1/1?q=a","param":"q","evidence":"is session-number-1","confidence":"Medium"}]}`)
	f.answers["core/view/message"] = func(url.Values) string {
		return fmt.Sprintf(`{"message":{"timestamp":"%d","rtt":"20","requestHeader":"POST http://a.example/orders HTTP/1.1\r\nHost: a.example\r\n\r\n",
			"requestBody":"p=right+password","responseHeader":"HTTP/1.1 200 OK\r\n\r\n","responseBody":"this is session-number-1"}}`, sent.UnixMilli())
	}
	j, out := signedIn(t, f, &members{})
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := read(t, out)
	if got := slices.Compact(r.phases); !slices.Equal(got, []report.Phase{report.SigningIn, report.Crawling, report.Passive, report.Active}) {
		t.Errorf("phases = %v", got)
	}
	if r.end.Stopped != "" || r.end.SignIn != nil || len(r.findings) != 1 {
		t.Fatalf("result = %+v", r)
	}
	// The request shows that it had a session, and nothing says which one.
	x := r.findings[0]
	if x.Unsure || x.URL != "http://a.example/orders;sid=[hidden]/1?q=a" || x.Evidence != "is [hidden]" ||
		!strings.Contains(x.Request.Text, "Cookie: sid=[hidden]") || !strings.Contains(x.Request.Text, "p=[hidden]") || !strings.HasSuffix(x.Response.Text, "this is [hidden]") {
		t.Errorf("finding = %+v", x)
	}
	for _, s := range []string{"session-number", "right password", "right+password"} {
		if strings.Contains(out.String(), s) {
			t.Errorf("%q is in the output", s)
		}
	}
	if n := f.called("spider/action/scan"); n != 1 {
		t.Errorf("links were followed %d times", n)
	}
	if !strings.Contains(out.String(), `{"session":{"state":"signed_in"`) {
		t.Errorf("nothing about the session in %s", out)
	}
}

// asks sends a request as ZAP does.
func asks(t *testing.T, j *job) func() {
	t.Helper()
	proxy := &url.URL{Scheme: "http", Host: j.keeper.Addr().String()}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	return func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://a.example/orders", nil)
		if err != nil {
			t.Error(err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		_ = resp.Body.Close()
	}
}

// The browser may have missed pages while the session was renewed.
func TestLinksAreFollowedAgainAfterARenewal(t *testing.T) {
	app := &members{}
	f := newFake()
	j, out := signedIn(t, f, app)
	ask, status := asks(t, j), f.answers["ajaxSpider/view/status"]
	lost := false
	f.answers["ajaxSpider/view/status"] = func(v url.Values) string {
		if !lost {
			lost = true
			app.live.Store(0)
			ask()
		}
		return status(v)
	}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := read(t, out); r.end.Stopped != "" || f.called("spider/action/scan") != 2 || f.called("spider/action/setOptionMaxDepth?Integer=2") != 1 {
		t.Errorf("end = %+v, links followed %d times", r.end, f.called("spider/action/scan"))
	}
}

func TestScanThatCannotSignIn(t *testing.T) {
	app := &members{}
	app.refuse.Store(true)
	f := newFake()
	j, out := signedIn(t, f, app)
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := read(t, out)
	if r.end.SignIn == nil || r.end.SignIn.Reason != engine.ReasonCredentials || len(r.findings) != 0 || !slices.Equal(r.phases, []report.Phase{report.SigningIn}) {
		t.Errorf("result = %+v", r)
	}
	if f.called("core/action/accessUrl") != 0 || f.called("core/view/alerts") != 0 {
		t.Errorf("ZAP was used: %q", f.calls)
	}
}

// Without a session everything ends at once, which is not the end of the scan.
func TestSessionLostMeanwhile(t *testing.T) {
	for _, name := range []string{"core/action/accessUrl", "pscan/view/recordsToScan"} {
		f := newFake()
		j, out := signedIn(t, f, &members{})
		j.cfg.Full = false
		answer := f.answers[name]
		f.answers[name] = func(v url.Values) string {
			j.keeper.Stop() // as when it gives up
			if name == "core/action/accessUrl" {
				return `{"accessUrl":[{"responseHeader":"HTTP/1.1 503 Service Unavailable\r\nwhisker-gateway: session_lost\r\n\r\n"}]}`
			}
			_ = answer(v)
			return `{"recordsToScan":"0"}`
		}
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != report.StoppedSession || r.end.Unreached != "" || len(r.end.Rules) != 0 {
			t.Errorf("%s: %+v", name, r.end)
		}
	}
}

// The worker only sees the last lines of a job.
func TestLastLinesSayHowItGoes(t *testing.T) {
	var out bytes.Buffer
	w := &writer{w: &out, left: 1 << 20}
	_ = w.line(report.Line{Progress: &report.Progress{Phase: report.Active, URLs: 7}})
	for i := range 100 {
		_ = w.line(report.Line{Session: &engine.Session{State: engine.SessionSignedIn, Renewals: i}})
		lines := slices.Collect(bytes.Lines(out.Bytes()))
		last := bytes.Join(lines[max(0, len(lines)-20):], nil)
		if p, s, ok := report.Last(last); !ok || p.URLs != 7 || s == nil || s.Renewals != i {
			t.Fatalf("after %d: %+v, %+v, %v", i, p, s, ok)
		}
	}
}

// What was found until the session was lost stays, and a request that may
// have had none is not the one to show if there is another.
func TestScanThatLosesItsSession(t *testing.T) {
	app := &members{}
	f := newFake()
	j, out := signedIn(t, f, app)
	ask := asks(t, j)
	sure, unsure := time.Now().Add(-time.Minute), time.Time{}
	f.answers["spider/view/status"] = func(url.Values) string {
		if !unsure.IsZero() {
			return `{"status":"40"}`
		}
		// Nobody can tell whether there is a session, and then there is none.
		app.live.Store(0)
		app.down.Store(true)
		ask()
		unsure = time.Now()
		time.Sleep(5 * time.Millisecond)
		app.down.Store(false)
		for range 5 {
			ask()
			app.live.Store(0)
		}
		return `{"status":"40"}`
	}
	f.answers["core/view/message"] = func(v url.Values) string {
		at := sure
		if v.Get("id") == "2" {
			at = unsure
		}
		return fmt.Sprintf(`{"message":{"timestamp":"%d","rtt":"1","requestHeader":"GET /%s HTTP/1.1\r\n\r\n","requestBody":"","responseHeader":"HTTP/1.1 200 OK\r\n\r\n","responseBody":"hi"}}`, at.UnixMilli(), v.Get("id"))
	}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := read(t, out)
	if r.end.Stopped != report.StoppedSession || len(r.end.Rules) != 0 || len(r.findings) != 3 || f.called("ascan/action/scan") != 0 {
		t.Fatalf("result = %+v", r)
	}
	header, get, post := r.findings[0], r.findings[1], r.findings[2]
	if header.Unsure || header.Method != "GET" || header.Confidence != "medium" || get.Unsure || !post.Unsure {
		t.Errorf("findings = %+v, %+v and %+v", header, get, post)
	}
	if !strings.Contains(out.String(), `{"session":{"state":"lost"`) {
		t.Errorf("nothing about the session in %s", out)
	}
}
