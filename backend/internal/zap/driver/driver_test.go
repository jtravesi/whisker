package driver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

// fakeZAP answers the API with what each test says, and remembers the calls.
type fakeZAP struct {
	mu      sync.Mutex
	calls   []string
	answers map[string]func(url.Values) string
}

func always(s string) func(url.Values) string { return func(url.Values) string { return s } }

// inTurn gives each answer once, and then the last one.
func inTurn(answers ...string) func(url.Values) string {
	return func(url.Values) string {
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return a
	}
}

func newFake() *fakeZAP {
	return &fakeZAP{answers: map[string]func(url.Values) string{
		"core/view/version":        always(`{"version":"2.17.1"}`),
		"pscan/view/scanners":      always(`{"scanners":[{"id":"10020"},{"id":"10096"}]}`),
		"ascan/view/scanners":      always(`{"scanners":[{"id":"40012"},{"id":"40018"}]}`),
		"core/action/accessUrl":    always(`{"accessUrl":[{"responseHeader":"HTTP/1.1 200 OK\r\n\r\n"}]}`),
		"spider/action/scan":       always(`{"scan":"0"}`),
		"spider/view/status":       inTurn(`{"status":"40"}`, `{"status":"100"}`),
		"ajaxSpider/view/status":   inTurn(`{"status":"running"}`, `{"status":"stopped"}`),
		"pscan/view/recordsToScan": inTurn(`{"recordsToScan":"3"}`, `{"recordsToScan":"0"}`),
		"context/view/context":     always(`{"context":{"id":"2"}}`),
		"ascan/action/scan":        always(`{"scan":"0"}`),
		"ascan/view/status":        inTurn(`{"status":"10"}`, `{"status":"100"}`),
		"ascan/view/scanProgress": always(`{"scanProgress":["http://a.example",{"HostProcess":[
			{"Plugin":["XSS","40012","release","Complete","10","5","1"]},{"Plugin":["SQL","40018","release","Skipped","0","0","0"]},
			{"Plugin":["Helper","40016","release","Complete","0","0","0"]}]}]}`),
		"ajaxSpider/view/numberOfResults": always(`{"numberOfResults":"7"}`),
		"core/view/urls":                  always(`{"urls":["http://a.example/","http://a.example/x#1","http://a.example/x","http://b.example/"]}`),
		"search/view/urlsByHeaderRegex":   always(`{"urlsByHeaderRegex":[{"id":"9","url":"http://a.example/blocked","code":"403"}]}`),
		"core/view/alerts": always(`{"alerts":[
			{"pluginId":"10020","messageId":"1","method":"GET","url":"http://a.example/orders/1","param":"x-frame-options","confidence":"Medium"},
			{"pluginId":"10020","messageId":"2","method":"POST","url":"http://a.example/orders/2","param":"x-frame-options","confidence":"High"},
			{"pluginId":"10020","messageId":"9","method":"GET","url":"http://a.example/blocked","param":"x-frame-options","confidence":"High"},
			{"pluginId":"10020","messageId":"4","method":"GET","url":"http://b.example/","param":"x-frame-options","confidence":"High"},
			{"pluginId":"10096","messageId":"1","method":"GET","url":"http://a.example/","param":"","confidence":"Low"},
			{"pluginId":"40012","messageId":"1","method":"GET","url":"http://a.example/orders/1?q=a","param":"q","evidence":"<b>s3cr3t","confidence":"Medium"},
			{"pluginId":"40012","messageId":"2","method":"GET","url":"http://a.example/orders/2?q=a","param":"q","confidence":"False Positive"},
			{"pluginId":"40012","messageId":"2","method":"POST","url":"http://a.example/orders/2?q=a","param":"q","confidence":"Low"}]}`),
		"core/view/message": func(v url.Values) string {
			return `{"message":{"requestHeader":"GET /` + v.Get("id") + ` HTTP/1.1\r\nCookie: a=s3cr3t\r\n\r\n","requestBody":"","responseHeader":"HTTP/1.1 200 OK\r\n\r\n","responseBody":"hi"}}`
		},
	}}
}

func (f *fakeZAP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/JSON/"), "/")
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-ZAP-API-Key") != "key" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.calls = append(f.calls, name+"?"+r.PostForm.Encode())
	answer := `{"Result":"OK"}`
	if fn := f.answers[name]; fn != nil {
		answer = fn(r.PostForm)
	}
	if answer == "" {
		w.WriteHeader(http.StatusBadRequest)
		answer = `{"code":"url_not_found","message":"x"}`
	}
	_, _ = io.WriteString(w, answer)
}

func (f *fakeZAP) called(name string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, name) {
			n++
		}
	}
	return n
}

func config(full bool) report.Config {
	cfg := report.Config{
		StartURL: "http://a.example/", Hosts: []scope.Host{{Name: "a.example", Port: 80}}, Full: full,
		Passive: []int{10020}, Crawl: 60, Total: 60, Collect: 60, OutputBytes: 1 << 20,
	}
	if full {
		cfg.Active, cfg.Helpers = []int{40012, 40018}, []int{40016}
	}
	return cfg
}

func scopeOf(cfg report.Config) scope.Scope {
	return scope.Scope{Hosts: cfg.Hosts, Allowed: cfg.Allowed, Excluded: cfg.Excluded}
}

// newJob is a job against the fake, without starting anything.
func newJob(t *testing.T, f *fakeZAP, cfg report.Config) (*job, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	out := &bytes.Buffer{}
	return &job{
		cfg: cfg, zap: &api{base: srv.URL, key: "key", http: srv.Client()}, dead: make(chan struct{}),
		log: slog.New(slog.DiscardHandler), out: &writer{w: out, left: cfg.OutputBytes}, poll: time.Millisecond,
		space: func() float64 { return 1 }, start: time.Now(),
	}, out
}

type result struct {
	start    report.Start
	phases   []report.Phase
	findings []report.Finding
	end      report.End
}

func read(t *testing.T, out *bytes.Buffer) result {
	t.Helper()
	var r result
	ended := false
	for line := range bytes.Lines(out.Bytes()) {
		var l report.Line
		if err := json.Unmarshal(line, &l); err != nil || ended {
			t.Fatalf("line %q, after the end %v: %v", line, ended, err)
		}
		switch {
		case l.Start != nil:
			r.start = *l.Start
		case l.Progress != nil:
			r.phases = append(r.phases, l.Progress.Phase)
		case l.Finding != nil:
			r.findings = append(r.findings, *l.Finding)
		case l.End != nil:
			r.end, ended = *l.End, true
		}
	}
	if !ended {
		t.Fatalf("no end in %s", out)
	}
	return r
}

func TestFullScan(t *testing.T) {
	f := newFake()
	j, out := newJob(t, f, config(true))
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := read(t, out)
	if r.start.Version != "2.17.1" || !slices.Equal(r.start.Rules, []int{10020, 10096, 40012, 40018}) {
		t.Errorf("start = %+v", r.start)
	}
	if got := slices.Compact(r.phases); !slices.Equal(got, []report.Phase{report.Crawling, report.Passive, report.Active}) {
		t.Errorf("phases = %v", got)
	}
	// The one with the skipped rule did not finish, and helpers find nothing.
	if e := r.end; e.Stopped != "" || e.Unreached != "" || e.NoBrowser || e.URLs != 2 || !slices.Equal(e.Rules, []int{40012, 10020}) {
		t.Errorf("end = %+v", e)
	}
	// Outside the scope, answered by the gateway, not in the table and false
	// positives are not there. The clearest case is the one to show.
	if len(r.findings) != 3 {
		t.Fatalf("findings = %+v", r.findings)
	}
	header, xss, post := r.findings[0], r.findings[1], r.findings[2]
	if header.Rule != 10020 || header.Method != "POST" || header.Confidence != "high" || header.URLTotal != 2 ||
		!slices.Equal(header.URLs, []string{"http://a.example/orders/1", "http://a.example/orders/2"}) {
		t.Errorf("header = %+v", header)
	}
	if xss.Rule != 40012 || xss.Method != "GET" || xss.Param != "q" || xss.Evidence != "<b>[masked]" || xss.URLTotal != 1 || post.Method != "POST" {
		t.Errorf("active = %+v and %+v", xss, post)
	}
	if strings.Contains(out.String(), "s3cr3t") {
		t.Error("the value of a cookie is in the output")
	}
	for _, want := range []string{
		"pscan/action/disableAllScanners?", "pscan/action/enableScanners?ids=10020", "ascan/action/disableAllScanners?",
		"ascan/action/enableScanners?ids=40012%2C40018%2C40016", "spider/action/setOptionPostForm?Boolean=true",
		"ascan/action/scan?contextId=2&recurse=true",
	} {
		if f.called(want) != 1 {
			t.Errorf("no call %q in %q", want, f.calls)
		}
	}
}

func TestPassiveScan(t *testing.T) {
	f := newFake()
	j, out := newJob(t, f, config(false))
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := read(t, out); len(r.findings) != 1 || !slices.Equal(r.end.Rules, []int{10020}) || slices.Contains(r.phases, report.Active) {
		t.Errorf("result = %+v", r)
	}
	if f.called("ascan/action/scan") != 0 || f.called("ascan/action/enableScanners") != 0 || f.called("spider/action/setOptionPostForm?Boolean=false") != 1 {
		t.Errorf("calls = %q", f.calls)
	}
}

func TestBrowser(t *testing.T) {
	for name, x := range map[string]struct {
		results   func(url.Values) string
		tries     int
		noBrowser bool
	}{
		"slow":   {inTurn(`{"numberOfResults":"0"}`, `{"numberOfResults":"4"}`), 2, false},
		"broken": {always(`{"numberOfResults":"0"}`), 2, true},
	} {
		f := newFake()
		f.answers["ajaxSpider/view/status"] = inTurn(`{"status":"running"}`, `{"status":"stopped"}`, `{"status":"running"}`, `{"status":"stopped"}`)
		f.answers["ajaxSpider/view/numberOfResults"] = x.results
		j, out := newJob(t, f, config(false))
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.NoBrowser != x.noBrowser || f.called("ajaxSpider/action/scan") != x.tries || len(r.findings) != 1 {
			t.Errorf("%s: end %+v, %d tries", name, r.end, f.called("ajaxSpider/action/scan"))
		}
	}
}

// ZAP answers before the browser starts, and refuses a second one.
func TestBrowserTakesAMomentToStart(t *testing.T) {
	f := newFake()
	f.answers["ajaxSpider/view/status"] = inTurn(`{"status":"stopped"}`, `{"status":"stopped"}`, `{"status":"running"}`, `{"status":"running"}`, `{"status":"stopped"}`)
	f.answers["ajaxSpider/view/numberOfResults"] = inTurn(`{"numberOfResults":"0"}`, `{"numberOfResults":"0"}`, `{"numberOfResults":"4"}`)
	j, out := newJob(t, f, config(false))
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := read(t, out); r.end.NoBrowser || f.called("ajaxSpider/action/scan") != 1 || len(r.findings) != 1 {
		t.Errorf("end %+v, %d tries", r.end, f.called("ajaxSpider/action/scan"))
	}
}

// A job that must end keeps what it found, and says that it is not all.
func TestStopsEarly(t *testing.T) {
	t.Run("time", func(t *testing.T) {
		f := newFake()
		f.answers["ascan/view/status"] = always(`{"status":"10"}`)
		f.answers["ajaxSpider/view/status"] = always(`{"status":"stopped"}`)
		cfg := config(true)
		cfg.Total = 1
		j, out := newJob(t, f, cfg)
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		r := read(t, out)
		if r.end.Stopped != report.StoppedTime || len(r.end.Rules) != 0 || len(r.findings) != 3 || f.called("ascan/action/stopAllScans") != 1 {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("space", func(t *testing.T) {
		f := newFake()
		f.answers["spider/view/status"] = always(`{"status":"10"}`)
		j, out := newJob(t, f, config(true))
		j.space = func() float64 { return 0.05 }
		// Below the first limit the crawl ends, and below the second, the job.
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != report.StoppedSpace || f.called("spider/action/stop?scanId=0") != 1 || f.called("ascan/action/scan") != 0 {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("crawl", func(t *testing.T) {
		f := newFake()
		f.answers["spider/view/status"] = always(`{"status":"10"}`)
		f.answers["ajaxSpider/view/status"] = always(`{"status":"running"}`)
		f.answers["ajaxSpider/view/numberOfResults"] = always(`{"numberOfResults":"0"}`)
		cfg := config(false)
		cfg.Crawl = 0
		j, out := newJob(t, f, cfg)
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != "" || len(r.end.Rules) != 1 || f.called("spider/action/stop?scanId=0") != 1 || f.called("ajaxSpider/action/stop") != 1 ||
			r.end.NoBrowser || f.called("ajaxSpider/action/scan") != 1 {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("busy", func(t *testing.T) {
		// One question without an answer changes nothing.
		f := newFake()
		f.answers["ascan/view/status"] = inTurn("", "", `{"status":"10"}`, "", `{"status":"100"}`)
		f.answers["search/view/urlsByHeaderRegex"] = always("")
		j, out := newJob(t, f, config(true))
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != "" || len(r.end.Rules) != 2 || len(r.findings) != 3 {
			t.Errorf("result = %+v", r)
		}
		f = newFake()
		f.answers["spider/view/status"] = always("")
		j, out = newJob(t, f, config(true))
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != report.StoppedError || len(r.findings) != 3 || f.called("spider/action/stopAllScans") != 1 {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("collect", func(t *testing.T) {
		cfg := config(true)
		cfg.Collect = 0
		j, out := newJob(t, newFake(), cfg)
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != report.StoppedTime || len(r.findings) != 0 {
			t.Errorf("result = %+v", r)
		}
	})
	t.Run("output", func(t *testing.T) {
		cfg := config(true)
		cfg.OutputBytes = 900
		j, out := newJob(t, newFake(), cfg)
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Stopped != report.StoppedOutput {
			t.Errorf("result = %+v", r)
		}
	})
}

func TestUnreached(t *testing.T) {
	for want, answer := range map[string]string{
		"no_response":     "", // ZAP's own error
		"invalid_address": `{"accessUrl":[{"responseHeader":"HTTP/1.1 502 Bad Gateway\r\nwhisker-gateway: invalid_address\r\n\r\n"}]}`,
	} {
		f := newFake()
		f.answers["core/action/accessUrl"] = always(answer)
		j, out := newJob(t, f, config(true))
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := read(t, out); r.end.Unreached != want || f.called("core/action/accessUrl") != 3 || f.called("spider/action/scan") != 0 {
			t.Errorf("result = %+v", r)
		}
	}
	// An application that takes a while to answer.
	f := newFake()
	f.answers["core/action/accessUrl"] = inTurn("", `{"accessUrl":[{"responseHeader":"HTTP/1.1 500 Oops\r\n\r\n"}]}`)
	j, out := newJob(t, f, config(false))
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := read(t, out); r.end.Unreached != "" || len(r.findings) != 1 {
		t.Errorf("result = %+v", r)
	}
}

func TestFailures(t *testing.T) {
	f := newFake()
	f.answers["spider/view/status"] = always(`{"status":"10"}`)
	j, _ := newJob(t, f, config(true))
	dead := make(chan struct{})
	close(dead)
	j.dead = dead
	if err := j.run(t.Context()); err == nil || !strings.Contains(err.Error(), "ZAP stopped") {
		t.Errorf("ZAP stopped: %v", err)
	}
	for _, name := range []string{
		"core/view/version", "pscan/action/enableScanners", "context/action/includeInContext", "spider/action/scan", "ajaxSpider/action/scan",
		"ascan/action/scan", "ascan/view/scanProgress", "core/view/alerts", "core/view/message",
	} {
		f := newFake()
		f.answers[name] = always("")
		j, _ := newJob(t, f, config(true))
		if err := j.run(t.Context()); err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "url_not_found") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Alerts come in pages, and a finding keeps only some of its URLs.
func TestManyAlerts(t *testing.T) {
	const total = alertPage*2 + 10
	f := newFake()
	f.answers["core/view/alerts"] = func(v url.Values) string {
		start, _ := strconv.Atoi(v.Get("start"))
		var list []string
		for i := start; i < min(start+alertPage, total); i++ {
			list = append(list, fmt.Sprintf(`{"pluginId":"10020","messageId":"1","method":"GET","url":"http://a.example/p%d","param":"h","confidence":"Low"}`, i))
		}
		return `{"alerts":[` + strings.Join(list, ",") + `]}`
	}
	j, out := newJob(t, f, config(false))
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := read(t, out); len(r.findings) != 1 || r.findings[0].URLTotal != total || len(r.findings[0].URLs) != report.MaxURLs {
		t.Errorf("%d findings", len(r.findings))
	}
}

func TestPatterns(t *testing.T) {
	cfg := report.Config{
		Hosts:   []scope.Host{{Name: "a.example", Port: 80}, {Name: "a.example", Port: 8443}, {Name: "::1", Port: 443}},
		Allowed: []string{"/shop", "/a b(c)"}, Excluded: []string{"/shop/logout"},
	}
	in, out := patterns(cfg)
	allows := func(u string) bool {
		match := func(re string) bool { return regexp.MustCompile(re).MatchString(u) }
		return slices.ContainsFunc(in, match) && !slices.ContainsFunc(out, match)
	}
	for u, want := range map[string]bool{
		"http://a.example/shop":                     true,
		"http://a.example:80/shop/cart?x=/":         true,
		"https://a.example:8443/shop?x":             true,
		"https://[::1]/shop":                        true,
		"http://a.example/a%20b%28c%29/d":           true,
		"http://a.example/a b(c)":                   true,
		"http://a.example/shopping":                 false,
		"http://a.example/":                         false,
		"http://a.example:8080/shop":                false,
		"https://a.example/shop":                    false,
		"http://axexample/shop":                     false,
		"http://evil.example/http://a.example/shop": false,
		"http://a.example/shop/logout":              false,
		"http://a.example/shop/Logout?now":          false,
		"http://a.example/shop/logout-help":         true,
	} {
		if got := allows(u); got != want {
			t.Errorf("%s: in the scope %v, in %q, out %q", u, got, in, out)
		}
	}
	in, _ = patterns(report.Config{Hosts: cfg.Hosts[:1]})
	if re := regexp.MustCompile(in[0]); !re.MatchString("http://a.example") || !re.MatchString("http://a.example/x") || re.MatchString("http://a.example.evil/") {
		t.Errorf("without paths: %q", in)
	}
}

func TestForward(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b, _ := io.ReadAll(c)
			_, _ = c.Write(append([]byte("got "), b...))
			_ = c.Close()
		}
	}()
	addr, err := forward(t.Context(), socket)
	if err != nil || !addr.IP.IsLoopback() {
		t.Fatal(addr, err)
	}
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "hello")
	_ = c.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); string(b) != "got hello" || err != nil {
		t.Errorf("read %q, %v", b, err)
	}
}

func TestArguments(t *testing.T) {
	args := strings.Join(arguments(report.Config{MemoryBytes: 4 << 30}, "key", 1234, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 99}), " ")
	for _, want := range []string{
		"-Xmx1536m", "-silent", "-host 127.0.0.1 -port 1234", "api.key=key", "callhome.telemetry.enabled=false",
		"httpProxy.enabled=true", "httpProxy.host=127.0.0.1", "httpProxy.port=99",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("no %q in %s", want, args)
		}
	}
}

func TestTail(t *testing.T) {
	var out tail
	_, _ = io.WriteString(&out, strings.Repeat("a", 5000))
	_, _ = io.WriteString(&out, "the end\n")
	if s := out.String(); len(s) > 4<<10 || !strings.HasSuffix(s, "the end") {
		t.Errorf("%d bytes", len(s))
	}
}
