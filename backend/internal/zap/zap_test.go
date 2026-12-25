package zap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

func newTool(t testing.TB) (scans.Tool, *bytes.Buffer) {
	t.Helper()
	log := &bytes.Buffer{}
	tool, err := New(Config{
		Image: "whisker-zap:local", Timeout: 4 * time.Hour, Crawl: 30 * time.Minute, MemoryBytes: 4 << 30, NanoCPUs: 2e9,
		MaxOutputBytes: 64 << 20, ScansVolume: "whisker_gateway-scans",
	}, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return tool, log
}

func target(full bool) *scans.Target {
	return &scans.Target{
		ID: uuid.New(), StartURL: "http://a.example/", Full: full, Access: uuid.New(),
		Scope: scope.Scope{Hosts: []scope.Host{{Name: "a.example", Port: 80}}, Excluded: []string{"/logout"}},
	}
}

func output(lines ...any) jobs.Result {
	var b strings.Builder
	b.WriteString(`{"start":{"version":"2.17.1","rules":[1]}}` + "\n")
	for _, l := range lines {
		if s, ok := l.(string); ok {
			b.WriteString(s + "\n")
			continue
		}
		j, _ := json.Marshal(l)
		b.Write(append(j, '\n'))
	}
	return jobs.Result{Output: docker.Output{Stdout: []byte(b.String())}}
}

var end = report.Line{End: &report.End{Rules: []int{40012, 10020}, URLs: 3}}

func xss() report.Finding {
	return report.Finding{
		Rule: 40012, Method: "GET", URL: "http://a.example/search?q=<b>", Param: "q", Evidence: "<b>", Confidence: "medium",
		Request: report.Message{Text: "GET / HTTP/1.1"}, Response: report.Message{Text: "HTTP/1.1 200 OK\n\n<b>"},
		URLs: []string{"http://a.example/search?q=<b>"}, URLTotal: 1,
	}
}

func parse(t *testing.T, target *scans.Target, res jobs.Result) (scans.Outcome, string) {
	t.Helper()
	tool, log := newTool(t)
	out, err := tool.Parse(t.Context(), scans.ToolJob{Target: target}, res)
	if err != nil {
		t.Fatal(err)
	}
	if err := scans.CheckOutcome(out); err != nil {
		t.Fatal(err)
	}
	return out, log.String()
}

func TestVersionMatchesDockerfile(t *testing.T) {
	b, err := os.ReadFile("../../../tools/zap/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(?m)^ARG ZAP_IMAGE=\S+:([0-9.]+)@sha256:[0-9a-f]{64}$`).FindSubmatch(b); m == nil || string(m[1]) != Version {
		t.Fatalf("Dockerfile has %q, the adapter %q", m, Version)
	}
}

func TestSpec(t *testing.T) {
	tool, _ := newTool(t)
	policy := dockerproxy.Policy{
		Images: []string{"whisker-zap:local"}, UploadsVolume: "whisker_uploads", GatewayScansVolume: "whisker_gateway-scans",
		MaxMemory: 8 << 30, MaxNanoCPUs: 4e9, MaxPids: 1536, MaxLogBytes: 512 << 20,
	}
	settings := func(target *scans.Target) report.Config {
		t.Helper()
		s, err := tool.Spec(scans.ToolJob{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		c := jobs.ContainerSpec("whisker_uploads", s)
		if err := policy.CheckCreate(c); err != nil {
			t.Errorf("the proxy refuses it: %v", err)
		}
		if b, _ := json.Marshal(c); len(b) > 60<<10 {
			t.Errorf("a request of %d bytes", len(b))
		}
		if m := s.Mounts; len(m) != 1 || m[0].Subpath != target.Access.String() || !m[0].ReadOnly {
			t.Errorf("mounts = %+v", m)
		}
		var cfg report.Config
		if err := json.Unmarshal([]byte(strings.TrimPrefix(s.Env[0], report.ConfigEnv+"=")), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := settings(target(true))
	if cfg.StartURL != "http://a.example/" || !slices.Contains(cfg.Active, 40012) || !slices.Contains(cfg.Helpers, 40016) || !cfg.Full ||
		!slices.Equal(cfg.Excluded, []string{"/logout"}) || cfg.Crawl != 1800 || cfg.Total != 4*3600-300 || cfg.Collect != 225 {
		t.Errorf("full = %+v", cfg)
	}
	if cfg := settings(target(false)); len(cfg.Active)+len(cfg.Helpers) != 0 || cfg.Full || !slices.Contains(cfg.Passive, 10020) {
		t.Errorf("passive = %+v", cfg)
	}
	// A scope that does not fit is left to the gateway.
	long := target(true)
	for i := range 100 {
		long.Scope.Allowed = append(long.Scope.Allowed, fmt.Sprintf("/%d/%s", i, strings.Repeat(`"<`, 200)))
	}
	if cfg := settings(long); len(cfg.Allowed) != 0 || len(cfg.Excluded) != 0 || len(cfg.Hosts) != 1 {
		t.Errorf("long = %+v", cfg)
	}
	long.SignIn = &scans.SignIn{Config: engine.Config{Method: signin.MethodHTTP, Scope: long.Scope}}
	if cfg := settings(long); cfg.SignIn == nil || cfg.SignIn.Method != signin.MethodHTTP || len(cfg.SignIn.Scope.Allowed) != 0 || len(cfg.SignIn.Scope.Hosts) != 1 {
		t.Errorf("long, signing in = %+v", cfg.SignIn)
	}
	if len(long.SignIn.Config.Scope.Allowed) == 0 {
		t.Error("the target changed")
	}
	for _, bad := range []*scans.Target{nil, {StartURL: "http://a.example/"}} {
		if _, err := tool.Spec(scans.ToolJob{Target: bad}); err == nil {
			t.Errorf("a job with %+v", bad)
		}
	}
}

func TestFindings(t *testing.T) {
	header := report.Finding{
		Rule: 10020, Method: "GET", URL: "http://a.example/", Param: "x-frame-options", Confidence: "high",
		URLs: []string{"http://a.example/", "http://a.example/logout", "http://b.example/", "http://a.example/x", "http://a.example/x"}, URLTotal: 900,
	}
	out, log := parse(t, target(true), output(report.Line{Progress: &report.Progress{Phase: report.Crawling}},
		report.Line{Finding: new(xss())}, report.Line{Finding: &header}, end))
	if len(out.Findings) != 2 || log != "" {
		t.Fatalf("%+v, log %s", out.Findings, log)
	}
	f := out.Findings[0]
	if f.Category != scans.CategoryDAST || f.RuleID != "40012" || !slices.Equal(f.CWE, []int{79}) || f.OWASP != "A05:2025" ||
		f.ToolVersion != Version || f.CVSS31Score == 0 || f.CVSS40Score == 0 || f.HTTP.Passive || f.HTTP.Param != "q" {
		t.Errorf("active = %+v", f)
	}
	h := out.Findings[1].HTTP
	if !h.Passive || h.URLTotal != 900 || !slices.Equal(h.URLs, []string{"http://a.example/", "http://a.example/x"}) {
		t.Errorf("passive = %+v", h)
	}
	if d := out.Dynamic; d.Partial != "" || d.URLs != 3 || !slices.Equal(d.Rules, []string{"40012", "10020"}) {
		t.Errorf("dynamic = %+v", d)
	}
}

// The program in the container may be taken over by what it visits.
func TestHostileFindings(t *testing.T) {
	for name, x := range map[string]struct {
		change  func(*report.Finding)
		passive bool
		log     string
	}{
		"rule left out":         {func(f *report.Finding) { f.Rule = 40015 }, false, "rule not allowed"},
		"unknown rule":          {func(f *report.Finding) { f.Rule = -1 }, false, "rule not allowed"},
		"active in passive":     {func(*report.Finding) {}, true, "rule not allowed"},
		"another host":          {func(f *report.Finding) { f.URL = "http://b.example/" }, false, "outside the scope"},
		"another port":          {func(f *report.Finding) { f.URL = "http://a.example:81/" }, false, "outside the scope"},
		"excluded":              {func(f *report.Finding) { f.URL = "http://a.example/logout" }, false, "outside the scope"},
		"excluded, in disguise": {func(f *report.Finding) { f.URL = "http://a.example/%6Cogout" }, false, "outside the scope"},
		"not a page":            {func(f *report.Finding) { f.URL = "javascript:alert(1)" }, false, "outside the scope"},
		"bad method":            {func(f *report.Finding) { f.Method = "<b>" }, false, "bad method"},
		"bad confidence":        {func(f *report.Finding) { f.Confidence = "sure" }, false, "bad method or confidence"},
	} {
		f := xss()
		x.change(&f)
		out, log := parse(t, target(!x.passive), output(report.Line{Finding: &f}, end))
		if len(out.Findings) != 0 || !strings.Contains(log, x.log) {
			t.Errorf("%s: %+v, log %s", name, out.Findings, log)
		}
	}
	// What fits in the scope is made safe to keep.
	f := xss()
	f.Param, f.Evidence = strings.Repeat("ñ", 500), "\x00\x1b[2J s3cr3t"+strings.Repeat("e", 5000)
	f.Request.Text = "GET / HTTP/1.1\r\nAuthorization: Basic s3cr3t\r\n\r\n" + strings.Repeat("\x00", 40000)
	f.Response = report.Message{BinaryType: strings.Repeat("x", 5000), BinarySize: -4}
	f.URLTotal = -5
	for i := range 2000 {
		f.URLs = append(f.URLs, fmt.Sprintf("http://a.example/%d", i))
	}
	out, log := parse(t, target(true), output(report.Line{Finding: &f}, report.Line{Finding: &f}, end))
	if len(out.Findings) != 1 || !strings.Contains(log, "repeated") {
		t.Fatalf("%d findings, log %s", len(out.Findings), log)
	}
	if h := out.Findings[0].HTTP; strings.Contains(h.Request.Text+h.Evidence, "s3cr3t") || !h.Request.Cut || h.URLTotal != len(h.URLs) || strings.ContainsAny(h.Evidence, "\x00\x1b") {
		t.Errorf("%+v", h)
	}
}

func TestBadOutput(t *testing.T) {
	tool, _ := newTool(t)
	job := scans.ToolJob{Target: target(true)}
	start := string(output().Stdout)
	for name, x := range map[string]struct {
		res  jobs.Result
		want error
	}{
		"exit code":      {jobs.Result{ExitCode: 1, Output: docker.Output{Stdout: output(end).Stdout}}, nil},
		"empty":          {jobs.Result{}, nil},
		"rotated":        {jobs.Result{Output: docker.Output{Stdout: []byte(`{"end":{}}` + "\n")}}, scans.ErrOutputTooLarge},
		"no end":         {output(report.Line{Finding: new(xss())}), nil},
		"cut":            {jobs.Result{Output: docker.Output{Stdout: []byte(start + `{"finding":{"ru`)}}, nil},
		"not JSON":       {output("hello", end), nil},
		"after the end":  {output(end, end), nil},
		"did not fit":    {output(report.Line{End: &report.End{Stopped: report.StoppedOutput}}), scans.ErrOutputTooLarge},
		"unknown end":    {output(report.Line{End: &report.End{Stopped: "<b>"}}), nil},
		"unknown reason": {output(report.Line{End: &report.End{Unreached: "<b>"}}), nil},
	} {
		_, err := tool.Parse(t.Context(), job, x.res)
		if err == nil || (x.want != nil) != errors.Is(err, scans.ErrOutputTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := tool.Parse(t.Context(), scans.ToolJob{}, output(end)); err == nil {
		t.Error("a job without a target")
	}
}

func TestEnds(t *testing.T) {
	for _, x := range []struct {
		end                report.End
		partial, unreached string
	}{
		{report.End{Stopped: report.StoppedTime}, scans.JobFailTimeout, ""},
		{report.End{Stopped: report.StoppedSpace}, scans.JobFailOutOfMemory, ""},
		{report.End{Stopped: report.StoppedError}, scans.JobFailToolError, ""},
		{report.End{Unreached: "no_response", Rules: []int{40012}}, "", "no_response"},
	} {
		out, _ := parse(t, target(true), output(report.Line{End: &x.end}))
		if d := out.Dynamic; d.Partial != x.partial || d.Unreached != x.unreached || len(d.Rules) != 0 {
			t.Errorf("%+v: %+v", x.end, d)
		}
	}
	out, log := parse(t, target(true), output(report.Line{End: &report.End{
		NoBrowser: true, URLs: -1, Rules: []int{7777, 40012},
	}}))
	if d := out.Dynamic; d.URLs != 0 || !slices.Equal(d.Rules, []string{"40012"}) || !strings.Contains(log, "browser") {
		t.Errorf("%+v, log %s", d, log)
	}
}

// A passive scan cannot say that it ran the active rules.
func TestPassiveRules(t *testing.T) {
	out, _ := parse(t, target(false), output(end))
	if d := out.Dynamic; !slices.Equal(d.Rules, []string{"10020"}) {
		t.Errorf("rules = %q", d.Rules)
	}
}

func TestProgress(t *testing.T) {
	zap := &tool{}
	if got := zap.Codes([]byte(`{"start":{}}` + "\n" + `{"code":7}` + "\n" + `{"progress":{"phase":"active","urls":4}}` + "\n" + `{"code":9}` + "\n" + `{"code":"x"}` + "\n")); !slices.Equal(got, []int64{7, 9}) {
		t.Errorf("codes = %v", got)
	}
	if p, ok := zap.Progress([]byte(`{"progress":{"phase":"active","urls":4}}` + "\n")); !ok || p != (scans.Progress{Phase: "active", URLs: 4}) {
		t.Errorf("progress = %+v, %v", p, ok)
	}
	for _, bad := range []string{"", `{"progress":{"phase":"<b>","urls":4}}` + "\n", `{"progress":{"phase":"active","urls":-4}}` + "\n"} {
		if p, ok := zap.Progress([]byte(bad)); ok {
			t.Errorf("%q = %+v", bad, p)
		}
	}
}

func TestRules(t *testing.T) {
	set, err := loadRules()
	if err != nil {
		t.Fatal(err)
	}
	all := slices.Concat(set.passive, set.active, set.helpers, set.leftOut)
	if err := CheckRules(all); err != nil {
		t.Error(err)
	}
	if err := CheckRules(append(all[1:], 99999)); err == nil || !strings.Contains(err.Error(), "[99999]") || !strings.Contains(err.Error(), fmt.Sprint(all[:1])) {
		t.Errorf("another image: %v", err)
	}
	for name, change := range map[string][2]string{
		"unknown field":  {`"passive":`, `"extra": 1, "passive":`},
		"unknown CWE":    {`"cwe": 79,`, `"cwe": 1,`},
		"unknown impact": {`"impact": "`, `"impact": "x`},
		"bad vector":     {`"CVSS:3.1/AV:N`, `"CVSS:3.1/AV:Z`},
		"repeated":       {`"id": 40018`, `"id": 40012`},
		"no title":       {`"title": "`, `"title": "", "description": "`},
		"bad reason":     {`"reason": "denial`, `"reason": "x`},
	} {
		bad := bytes.Replace(rulesData, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(bad, rulesData) {
			t.Errorf("%s: nothing to change", name)
		}
		if _, err := parseRules(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(output(report.Line{Finding: new(xss())}, end).Stdout)
	tool, _ := newTool(f)
	job := scans.ToolJob{Target: target(true)}
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := tool.Parse(t.Context(), job, jobs.Result{Output: docker.Output{Stdout: b}})
		if err != nil {
			return
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Error(err)
		}
	})
}
