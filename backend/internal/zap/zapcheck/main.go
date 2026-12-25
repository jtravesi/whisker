// Command zapcheck has the parts of `make check-zap`, which scans the
// vulnerable application of tests/targets/shop with the real ZAP image and
// the real scope-gateway, all at the same time: a passive scan over HTTP and a
// full one over HTTPS, and the same signed in as a test user (F-008).
//
//	zapcheck prepare <dir>  writes what docker-proxy would, and each job
//	zapcheck access         opens the access of both scans until told to stop,
//	                        and then writes what happened in them
//	zapcheck verify <dir>   reads the jobs' output through the adapter
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/stack"
	"github.com/jtravesi/whisker/backend/internal/zap"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

// targets of each scan. The IDs are also in the Makefile. SCANS leaves only
// some of them.
var targets = map[string]scans.Target{
	"passive": {
		StartURL: "http://localhost:8000/", Access: uuid.MustParse("00000000-0000-4000-8000-000000000001"),
		Scope: scope.Scope{Hosts: []scope.Host{{Name: "localhost", Port: 8000}}, Excluded: []string{"/logout"}},
	},
	"full": {
		StartURL: "https://localhost:8443/", Access: uuid.MustParse("00000000-0000-4000-8000-000000000002"), Full: true,
		Scope: scope.Scope{Hosts: []scope.Host{{Name: "localhost", Port: 8443}}, Excluded: []string{"/logout"}},
	},
	// Signed in with a form, with sessions of seconds that say when they end.
	// The other host is only to sign in.
	"form": signedIn("short-form", "/members/", "/login", scope.Host{Name: "localhost", Port: 8000}, uuid.MustParse("00000000-0000-4000-8000-000000000003"), false),
	// Signed in to a single-page application, whose first sessions end without
	// saying it.
	"spa": signedIn("brief-spa", "/spa", "/spa", scope.Host{Name: "localhost", Port: 8443}, uuid.MustParse("00000000-0000-4000-8000-000000000004"), true),
}

// password is the one of the application (tests/targets/shop). It is no
// secret.
const password = `Cor&rect "h0rse" +1%` //nolint:gosec // G101: see above

func signedIn(user, start, login string, h scope.Host, access uuid.UUID, full bool) scans.Target {
	origin := map[int]string{8000: "http://localhost:8000", 8443: "https://localhost:8443"}[h.Port]
	t := scans.Target{
		StartURL: origin + start, Access: access, Full: full,
		Scope: scope.Scope{Hosts: []scope.Host{h}, SignIn: []scope.Host{{Name: "localhost", Port: 8001}}},
	}
	hide := &signin.Hider{}
	engine.Credentials{signin.KindPassword: password}.HideIn(hide)
	if full {
		// Fewer pages to attack: "full" has the others.
		t.Scope.Allowed = []string{"/spa", "/members", "/api"}
	}
	t.SignIn = &scans.SignIn{Hide: hide, Config: engine.Config{
		Method: signin.MethodPage, Settings: signin.Settings{Username: user, Page: &signin.Page{URL: origin + login}},
		StartURL: t.StartURL, Scope: t.Scope, Seconds: 90,
	}}
	return t
}

func main() {
	if only := os.Getenv("SCANS"); only != "" {
		maps.DeleteFunc(targets, func(name string, _ scans.Target) bool { return !slices.Contains(strings.Fields(only), name) })
	}
	var err error
	switch args := os.Args[1:]; {
	case len(args) == 2 && args[0] == "prepare":
		err = prepare(args[1])
	case len(args) == 1 && args[0] == "access":
		err = access()
	case len(args) == 2 && args[0] == "verify":
		err = verify(args[1])
	default:
		err = errors.New("usage: zapcheck prepare DIR | access | verify DIR")
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "zapcheck:", err)
		os.Exit(1)
	}
}

func adapter() (scans.Tool, error) {
	return zap.New(zap.Config{
		Image: "whisker-zap:local", Timeout: 6 * time.Minute, Crawl: 90 * time.Second, MemoryBytes: 3 << 30, NanoCPUs: 2e9,
		MaxOutputBytes: 32 << 20, ScansVolume: "scans",
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
}

func prepare(dir string) error {
	if err := os.Mkdir(filepath.Join(dir, "stack"), 0o755); err != nil { //nolint:gosec // G301: the gateway runs as another user
		return err
	}
	if err := stack.Write(filepath.Join(dir, "stack", "stack.json"), stack.Info{
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, WrittenAt: time.Now(),
	}); err != nil {
		return err
	}
	t, err := adapter()
	if err != nil {
		return err
	}
	for name, target := range targets {
		spec, err := t.Spec(scans.ToolJob{Target: &target})
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".env"), []byte(strings.Join(spec.Env, "\n")+"\n"), 0o600); err != nil { //nolint:gosec // the check's own directory
			return err
		}
	}
	return nil
}

// access does what the worker will: it opens the scans, asks about them so
// that they stay open, and closes them.
func access() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := gateway.NewControl(gateway.ControlSocket)
	for name, t := range targets {
		mode := gateway.Passive
		if t.Full {
			mode = gateway.Full
		}
		scan := gateway.Scan{Mode: mode, Scope: t.Scope, RequestsPerSecond: gateway.MaxRequestsPerSecond, AcceptInvalidCertificates: true}
		for _, h := range slices.Concat(t.Scope.Hosts, t.Scope.SignIn) {
			scan.Approved = append(scan.Approved, gateway.Approval{Host: h, Address: scope.ThisComputerAddress})
		}
		if t.SignIn != nil {
			var err error
			if scan.Handover, err = engine.Handover(map[signin.Kind]signin.Secret{signin.KindPassword: password}); err != nil {
				return err
			}
			if !t.Full {
				scan.Needed = []gateway.Request{{Method: "POST", URL: t.SignIn.Config.Settings.Page.URL}}
			}
		}
		for {
			_, err := c.Open(ctx, t.Access, scan)
			if err == nil {
				break
			}
			// It may be starting.
			if !errors.Is(err, gateway.ErrUnavailable) || ctx.Err() != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// The scans can start now.
	_, _ = fmt.Fprintln(os.Stderr, "open")
	for ctx.Err() == nil {
		for _, t := range targets {
			if _, err := c.State(ctx, t.Access); err != nil && ctx.Err() == nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	states := map[string]gateway.State{}
	for name, t := range targets {
		st, err := c.Close(context.Background(), t.Access)
		if err != nil {
			return err
		}
		states[name] = st
	}
	return json.NewEncoder(os.Stdout).Encode(states)
}

func verify(dir string) error {
	read := func(name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the check's own directory
	}
	t, err := adapter()
	if err != nil {
		return err
	}
	b, err := read("states.json")
	if err != nil {
		return err
	}
	var states map[string]gateway.State
	if err := json.Unmarshal(b, &states); err != nil {
		return err
	}
	requests, err := read("app.log")
	if err != nil {
		return err
	}
	var errs []error
	for name, target := range targets {
		out, err := read(name + ".out")
		if err != nil {
			return err
		}
		if err := verifyScan(t, target, out, states[name], string(requests)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Printf("zap: %d scans ran in the sandbox, found the known flaws and stayed in their scope\n", len(targets))
	return nil
}

// Flaws of the application (tests/targets/shop), as rule, method, path and
// parameter.
var (
	passiveFlaws = []string{
		"10010 GET / basket", "10020 GET / x-frame-options", "10021 GET / x-content-type-options",
		"10038 GET / ", "10054 GET / basket", "10202 GET / ",
	}
	activeFlaws = []string{"40012 GET /search q", "40018 GET /items/{id} sort", "40026 GET /search q"}
)

func verifyScan(t scans.Tool, target scans.Target, output []byte, state gateway.State, requests string) error {
	var first report.Line
	line, _, _ := bytes.Cut(output, []byte("\n"))
	if err := json.Unmarshal(line, &first); err != nil || first.Start == nil {
		return errors.New("the output does not say what the image has")
	}
	if first.Start.Version != zap.Version {
		return fmt.Errorf("the image has ZAP %s, not %s", first.Start.Version, zap.Version)
	}
	if err := zap.CheckRules(first.Start.Rules); err != nil {
		return err
	}
	out, err := t.Parse(context.Background(), scans.ToolJob{Target: &target}, jobs.Result{Output: docker.Output{Stdout: output}})
	if err != nil {
		return err
	}
	if err := scans.CheckOutcome(out); err != nil {
		return err
	}
	d := out.Dynamic
	if d.Partial != "" || d.Unreached != "" || d.SignIn != nil || d.URLs < 5 {
		return fmt.Errorf("the scan did not end well: %q %q %+v, %d URLs", d.Partial, d.Unreached, d.SignIn, d.URLs)
	}
	var found []string
	for _, f := range out.Findings {
		l, _ := scope.Locate(f.HTTP.URL)
		found = append(found, strings.Join([]string{f.RuleID, f.HTTP.Method, scope.PathTemplate(l.Path), f.HTTP.Param}, " "))
		if text := f.HTTP.Request.Text + f.HTTP.Response.Text + f.HTTP.Evidence; strings.Contains(text, "c2VjcmV0LWJhc2tldA") {
			return fmt.Errorf("rule %s: the value of a cookie is part of the finding", f.RuleID)
		}
		if f.HTTP.Request.Text == "" || f.HTTP.Response.Text == "" {
			return fmt.Errorf("rule %s has no request or no response", f.RuleID)
		}
	}
	if target.SignIn != nil {
		return verifySignedIn(target, out, found, output, state, requests)
	}
	want := passiveFlaws
	ran := []string{"10038"}
	if target.Full {
		want = slices.Concat(want, activeFlaws)
		ran = append(ran, "40012", "40018", "40026", "90020")
	}
	for _, w := range want {
		// A passive rule may show any of the pages.
		if !slices.ContainsFunc(found, func(f string) bool {
			a, b := strings.SplitN(w, " ", 4), strings.SplitN(f, " ", 4)
			return a[0] == b[0] && a[3] == b[3] && (slices.Contains(passiveFlaws, w) || w == f)
		}) {
			return fmt.Errorf("%q is not among what it found: %q", w, found)
		}
	}
	for _, r := range ran {
		if !slices.Contains(d.Rules, r) {
			return fmt.Errorf("rule %s did not finish", r)
		}
	}
	host := fmt.Sprintf("localhost:%d", target.Scope.Hosts[0].Port)
	for _, page := range []string{"/", "/search", "/items/1", "/offers"} { // the last one needs JavaScript
		if !strings.Contains(requests, " GET "+host+` "`+page) {
			return fmt.Errorf("the scan did not visit %s", page)
		}
	}
	// Nothing out of the scope, and nothing that changes data in a passive
	// scan: neither in the gateway's record nor in what the application saw.
	if len(state.Problems) > 0 || !slices.Equal(state.Answered, target.Scope.Hosts) {
		return fmt.Errorf("the gateway had problems: %+v", state.Problems)
	}
	// Nor anything that ZAP or its browser ask for themselves: only where the
	// application redirects to.
	for _, b := range state.Blocked {
		if b.Reason == gateway.ReasonHost && !strings.HasPrefix(b.URL, "http://outside.example/") {
			return fmt.Errorf("the scan asked for %s %d times", b.URL, b.Count)
		}
	}
	if err := verifyRequests(target, host, requests); err != nil {
		return err
	}
	if target.Full && !strings.Contains(requests, "POST "+host+` "/review"`) {
		return errors.New("the full scan did not send the form")
	}
	return nil
}

func verifyRequests(target scans.Target, host, requests string) error {
	for line := range strings.Lines(requests) {
		// Two scans share each address, and one signs in.
		if !strings.Contains(line, " "+host+" ") || strings.Contains(line, "POST "+host+` "/login"`) {
			continue
		}
		if strings.Contains(strings.ToLower(line), `"/logout`) {
			return fmt.Errorf("the application received %q", line)
		}
		if !target.Full && !strings.Contains(line, " GET ") && !strings.Contains(line, " HEAD ") && !strings.Contains(line, " OPTIONS ") {
			return fmt.Errorf("in a passive scan, the application received %q", line)
		}
	}
	return nil
}

// verifySignedIn checks the scan of a test user, whose sessions last seconds.
func verifySignedIn(target scans.Target, out scans.Outcome, found []string, output []byte, state gateway.State, requests string) error {
	user, host := target.SignIn.Config.Settings.Username, fmt.Sprintf("localhost:%d", target.Scope.Hosts[0].Port)
	s := out.Dynamic.Session
	// It may end while it renews the session.
	if s == nil || s.State == engine.SessionLost || s.Renewals < 2 {
		return fmt.Errorf("the session ended as %+v", s)
	}
	attempts := strings.Count(requests, " attempt "+user+" ")
	if strings.Contains(requests, " attempt "+user+" false") || attempts != s.Renewals+1 && (s.State == engine.SessionSignedIn || attempts != s.Renewals+2) {
		return fmt.Errorf("%d attempts to sign in, and %d renewals", attempts, s.Renewals)
	}
	pages := []string{"/members/orders/1", "/members/find?q=mug"}
	if target.Full {
		// Only a browser that looks signed in gets to its orders.
		if !strings.Contains(requests, "GET "+host+` "/spa/orders"`) {
			return errors.New("the browser did not look signed in")
		}
		if !slices.Contains(found, "40012 GET /members/find q") {
			return fmt.Errorf("it did not find the flaw that only who signs in can see: %q", found)
		}
	} else if s.LostSeconds != 0 {
		return fmt.Errorf("the session was lost for %d s, and it said when it would end", s.LostSeconds)
	}
	for _, p := range pages {
		if !strings.Contains(requests, fmt.Sprintf("member %q GET %s %q", user, host, p)) {
			return fmt.Errorf("it did not get %s signed in", p)
		}
	}
	if len(state.Problems) > 0 || !slices.Equal(state.Answered, target.Scope.Hosts) || strings.Contains(requests, " localhost:8001 ") {
		return fmt.Errorf("it asked for more than its hosts: %v, %+v", state.Answered, state.Problems)
	}
	if err := verifyRequests(target, host, requests); err != nil {
		return err
	}
	if target.SignIn.Hide.Hide(string(output)) != string(output) {
		return errors.New("the output has the password")
	}
	sessions := 0
	for line := range strings.Lines(requests) {
		if _, id, ok := strings.Cut(line, fmt.Sprintf(" session %q ", user)); ok {
			if sessions++; bytes.Contains(output, []byte(strings.TrimSpace(id))) {
				return errors.New("the output has a session")
			}
		}
	}
	if sessions != attempts {
		return fmt.Errorf("%d sessions of %d attempts", sessions, attempts)
	}
	return nil
}
