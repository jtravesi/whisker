package zap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

// gray is a target with a test user.
func gray(full bool) *scans.Target {
	t := target(full)
	t.Scope.SignIn = []scope.Host{{Name: "sso.example", Port: 443}}
	hide := &signin.Hider{}
	engine.Credentials{signin.KindPassword: "right password"}.HideIn(hide)
	t.SignIn = &scans.SignIn{Hide: hide, Config: engine.Config{
		Method: signin.MethodPage, StartURL: t.StartURL, Scope: t.Scope, Seconds: 90,
		Settings: signin.Settings{Username: "bob", Page: &signin.Page{URL: "http://a.example/login"}},
	}}
	return t
}

var signed = report.Line{Session: &engine.Session{State: engine.SessionSignedIn, Renewals: 2, LostSeconds: 7}}

// With the limits that docker-proxy has if nobody changes them.
func TestSpecOfAGrayBoxScan(t *testing.T) {
	limits, err := config.LoadProxy(func(key string) string { return map[string]string{"DOCKER_PROXY_IMAGES": "whisker-zap:local"}[key] })
	if err != nil {
		t.Fatal(err)
	}
	policy := dockerproxy.Policy{
		Images: limits.Images, UploadsVolume: limits.UploadsVolume, GatewayScansVolume: limits.GatewayScansVolume,
		MaxMemory: limits.MaxMemory, MaxNanoCPUs: limits.MaxNanoCPUs, MaxPids: limits.MaxPids, MaxLogBytes: limits.MaxLogBytes,
	}
	tool, _ := newTool(t)
	for _, full := range []bool{false, true} {
		target := gray(full)
		s, err := tool.Spec(scans.ToolJob{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		if err := policy.CheckCreate(jobs.ContainerSpec("whisker_uploads", s)); err != nil {
			t.Errorf("the proxy refuses it: %v", err)
		}
		var cfg report.Config
		if err := json.Unmarshal([]byte(strings.TrimPrefix(s.Env[0], report.ConfigEnv+"=")), &cfg); err != nil {
			t.Fatal(err)
		}
		// ZAP has no business in the sign-in hosts.
		if cfg.SignIn == nil || cfg.SignIn.Settings.Username != "bob" || len(cfg.SignIn.Scope.SignIn) != 1 || len(cfg.Hosts) != 1 {
			t.Errorf("settings = %+v", cfg)
		}
		if strings.Contains(s.Env[0], "right password") {
			t.Error("the password is in the settings of the container")
		}
	}
}

func TestGrayBoxFindings(t *testing.T) {
	// The program in the container should have hidden the password.
	f := xss()
	f.URL, f.Param, f.Evidence = "http://a.example/search?q=right%20password", "q-right password", "right password"
	f.Request.Text, f.Response.Text = "GET / HTTP/1.1\nCookie: sid=[hidden]", "HTTP/1.1 200 OK\n\nright password"
	f.URLs, f.Unsure = []string{"http://a.example/x/right%20password"}, true
	out, log := parse(t, gray(true), output(signed, report.Line{Finding: &f}, end))
	if len(out.Findings) != 1 || log != "" {
		t.Fatalf("%+v, log %s", out.Findings, log)
	}
	h := out.Findings[0].HTTP
	if b, _ := json.Marshal(h); strings.Contains(string(b), "password") || !h.Unsure || h.Evidence != "[hidden]" || !strings.HasSuffix(h.Request.Text, "sid=[hidden]") {
		t.Errorf("finding = %s", b)
	}
	if s := out.Dynamic.Session; s == nil || s.Renewals != 2 || s.LostSeconds != 7 {
		t.Errorf("session = %+v", s)
	}
	// Nobody was signed in here, so nothing is unsure.
	f = xss()
	f.Unsure = true
	if out, _ := parse(t, target(true), output(report.Line{Finding: &f}, end)); out.Findings[0].HTTP.Unsure {
		t.Error("a black box finding is unsure")
	}
	// The hosts to sign in are not part of what is tested.
	f.URL = "https://sso.example/authorize"
	if out, log := parse(t, gray(true), output(signed, report.Line{Finding: &f}, end)); len(out.Findings) != 0 || !strings.Contains(log, "outside the scope") {
		t.Errorf("a finding of a sign-in host: %+v", out.Findings)
	}
}

func TestGrayBoxEnds(t *testing.T) {
	out, _ := parse(t, gray(true), output(signed, report.Line{Finding: new(xss())}, report.Line{End: &report.End{Stopped: report.StoppedSession}}))
	if d := out.Dynamic; d.Partial != scans.JobFailSession || len(out.Findings) != 1 {
		t.Errorf("lost = %+v", d)
	}
	failed := engine.Result{Status: engine.Failed, Step: engine.StepPassword, Reason: engine.ReasonCredentials, Detail: "Wrong: right password", Picture: []byte("x")}
	out, _ = parse(t, gray(true), output(signed, report.Line{End: &report.End{SignIn: &failed}}))
	if s := out.Dynamic.SignIn; s == nil || s.Reason != engine.ReasonCredentials || s.Detail != "Wrong: [hidden]" || s.Picture != nil {
		t.Errorf("failed = %+v", s)
	}
	tool, _ := newTool(t)
	for name, x := range map[string]struct {
		target *scans.Target
		res    jobs.Result
	}{
		"nothing about the session":  {gray(true), output(end)},
		"a session of nobody":        {target(true), output(signed, end)},
		"a failed sign-in of nobody": {target(true), output(report.Line{End: &report.End{SignIn: &failed}})},
		"failed because it passed":   {gray(true), output(signed, report.Line{End: &report.End{SignIn: &engine.Result{Status: engine.Passed, Step: engine.StepCheck, Proof: &engine.Proof{}}}})},
		"a step of another method":   {gray(true), output(signed, report.Line{End: &report.End{SignIn: &engine.Result{Status: engine.Failed, Step: engine.StepScript, Reason: engine.ReasonPage}}})},
	} {
		if out, err := tool.Parse(t.Context(), scans.ToolJob{Target: x.target}, x.res); err == nil {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

func TestGrayBoxProgress(t *testing.T) {
	zap := &tool{}
	line := func(s string) string { return s + "\n" }
	running := line(`{"session":{"state":"signed_in","renewals":1}}`) + line(`{"progress":{"phase":"crawling","urls":4}}`) + line(`{"session":{"state":"lost","renewals":3}}`)
	if p, ok := zap.Progress([]byte(running)); !ok || p.Phase != "crawling" || p.Session == nil || p.Session.State != engine.SessionLost || p.Session.Renewals != 3 {
		t.Errorf("progress = %+v, %v", p, ok)
	}
	if p, ok := zap.Progress([]byte(line(`{"session":{"state":"<b>"}}`) + line(`{"progress":{"phase":"signing_in","urls":0}}`))); !ok || p.Phase != "signing_in" || p.Session != nil {
		t.Errorf("a session that cannot be = %+v, %v", p, ok)
	}
}
