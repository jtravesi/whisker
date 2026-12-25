// Package zap is the scan tool adapter of OWASP ZAP, for dynamic scans
// (F-007). It builds the sandboxed job, whose only way out is its socket in
// the scope-gateway, and turns its output, which is untrusted (SEC-15), into
// normalised findings.
package zap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

const (
	// Name of the tool in scans (the ScanTool enum).
	Name = "zap"
	// Version is the ZAP release in the image. It must match ZAP_VERSION in
	// tools/zap/Dockerfile (a test checks it).
	Version = "2.17.1"

	binary = "/usr/local/bin/zapdriver"
	// maxTmp is the most that a job may keep in its /tmp: what it visits.
	maxTmp = 1 << 30
	// pids: Java and up to three browsers, which count every thread. A gray
	// box scan may have one more, to sign in again.
	pids        = 1024
	pidsGrayBox = 1536
	// maxGrace is the time a job has left to write what it found when its
	// own limit ends.
	maxGrace = 5 * time.Minute
	// maxSettings bounds the job's settings, because docker-proxy takes no
	// large requests. With more paths than fit, only the gateway knows them.
	maxSettings = 40 << 10
)

// Config holds the jobs' image and limits.
type Config struct {
	Image string
	// Timeout is the whole job; Crawl, the part to find pages.
	Timeout, Crawl time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	MaxOutputBytes int
	// ScansVolume has the folder of each scan of the scope-gateway.
	ScansVolume string
}

type tool struct {
	cfg    Config
	rules  ruleSet
	logger *slog.Logger
}

// New returns the adapter.
func New(cfg Config, logger *slog.Logger) (scans.Tool, error) {
	if cfg.Image == "" || cfg.Timeout <= 0 || cfg.Crawl <= 0 || cfg.MemoryBytes <= 0 || cfg.NanoCPUs <= 0 ||
		cfg.MaxOutputBytes <= 0 || cfg.ScansVolume == "" {
		return nil, errors.New("zap: image, limits and volume are required")
	}
	rules, err := loadRules()
	if err != nil {
		return nil, err
	}
	return &tool{cfg, rules, logger}, nil
}

func (t *tool) Name() string           { return Name }
func (t *tool) Timeout() time.Duration { return t.cfg.Timeout }

// Spec implements scans.Tool.
func (t *tool) Spec(job scans.ToolJob) (jobs.Spec, error) {
	target := job.Target
	if target == nil || target.Access == uuid.Nil {
		return jobs.Spec{}, errors.New("zap: the job has no target")
	}
	grace := min(maxGrace, t.cfg.Timeout/4)
	cfg := report.Config{
		StartURL: target.StartURL, Hosts: target.Scope.Hosts, Allowed: target.Scope.Allowed, Excluded: target.Scope.Excluded,
		Full: target.Full, Passive: t.rules.passive,
		Crawl: int64(t.cfg.Crawl / time.Second), Total: int64((t.cfg.Timeout - grace) / time.Second),
		Collect:     int64(grace * 3 / 4 / time.Second),
		MemoryBytes: t.cfg.MemoryBytes, OutputBytes: int64(t.cfg.MaxOutputBytes),
	}
	if s := target.SignIn; s != nil {
		cfg.SignIn = &s.Config
	}
	if target.Full {
		cfg.Active, cfg.Helpers = t.rules.active, t.rules.helpers
	}
	b, err := json.Marshal(cfg)
	if err == nil && inRequest(b) > maxSettings {
		cfg.Allowed, cfg.Excluded = nil, nil
		if cfg.SignIn != nil {
			s := *cfg.SignIn
			s.Scope.Allowed, s.Scope.Excluded = nil, nil
			cfg.SignIn = &s
		}
		b, err = json.Marshal(cfg)
	}
	if err != nil {
		return jobs.Spec{}, err
	}
	threads := int64(pids)
	if target.SignIn != nil {
		threads = pidsGrayBox
	}
	return jobs.Spec{
		Image: t.cfg.Image, Entrypoint: []string{binary}, Env: []string{report.ConfigEnv + "=" + string(b)},
		Mounts:      []jobs.Mount{{Volume: t.cfg.ScansVolume, Subpath: target.Access.String(), Target: report.ScanDir, ReadOnly: true}},
		Limits:      jobs.Limits{NanoCPUs: t.cfg.NanoCPUs, MemoryBytes: t.cfg.MemoryBytes, Pids: threads, Timeout: t.cfg.Timeout},
		TmpfsBytes:  min(maxTmp, t.cfg.MemoryBytes/4),
		MaxStdout:   t.cfg.MaxOutputBytes,
		LogMaxBytes: opengrep.LogMaxBytes(t.cfg.MaxOutputBytes),
	}, nil
}

// inRequest is how long the settings are once written, as a text, in the
// request that creates the container.
func inRequest(settings []byte) int {
	b, _ := json.Marshal(string(settings))
	return len(b)
}

// Parse implements scans.Tool.
func (t *tool) Parse(ctx context.Context, job scans.ToolJob, res jobs.Result) (scans.Outcome, error) {
	if job.Target == nil {
		return scans.Outcome{}, errors.New("zap: the job has no target")
	}
	if res.ExitCode != 0 {
		return scans.Outcome{}, fmt.Errorf("zap exited with code %d", res.ExitCode)
	}
	if len(res.Stdout) == 0 {
		return scans.Outcome{}, errors.New("zap wrote no output")
	}
	if !bytes.HasPrefix(res.Stdout, []byte(`{"start":`)) {
		return scans.Outcome{}, fmt.Errorf("%w: the start of the output was rotated away", scans.ErrOutputTooLarge)
	}
	out := scans.Outcome{Findings: []scans.Finding{}}
	dropped := map[string]int{}
	seen := map[string]bool{}
	var end *report.End
	var session *engine.Session
	if (job.Target.SignIn == nil) != !bytes.Contains(res.Stdout, []byte(`{"session":`)) {
		return scans.Outcome{}, errors.New("zap output is not of this kind of scan")
	}
	for raw := range bytes.Lines(res.Stdout) {
		if end != nil {
			return scans.Outcome{}, errors.New("zap output goes on after its end")
		}
		var line report.Line
		if err := json.Unmarshal(raw, &line); err != nil {
			return scans.Outcome{}, errors.New("decode zap output: invalid JSON")
		}
		end = line.End
		if line.Session != nil {
			session = line.Session
		}
		if line.Finding == nil {
			continue
		}
		f, key, reason := t.finding(job.Target, *line.Finding)
		switch {
		case reason != "":
			dropped[reason]++
			continue
		case seen[key]:
			dropped["repeated"]++
			continue
		}
		seen[key] = true
		if len(out.Findings) == scans.MaxFindings {
			return scans.Outcome{}, fmt.Errorf("%w: over %d findings", scans.ErrOutputTooLarge, scans.MaxFindings)
		}
		out.Findings = append(out.Findings, f)
	}
	if end == nil {
		return scans.Outcome{}, errors.New("zap output has no end")
	}
	for reason, n := range dropped {
		t.logger.WarnContext(ctx, "zap results dropped", "scan_id", job.ScanID, "job_id", job.ID, "reason", reason, "count", n)
	}
	if end.NoBrowser {
		t.logger.WarnContext(ctx, "zap could not use its browser: pages that need JavaScript may be missing", "scan_id", job.ScanID, "job_id", job.ID)
	}
	d, err := t.dynamic(*end, job.Target)
	if err != nil {
		return scans.Outcome{}, err
	}
	if session != nil {
		if s, ok := session.Verify(time.Now()); ok {
			d.Session = &s
		}
	}
	out.Dynamic = d
	return out, nil
}

var gatewayReason = regexp.MustCompile(`^[a-z_]{1,64}$`)

func (t *tool) dynamic(end report.End, target *scans.Target) (*scans.Dynamic, error) {
	d := &scans.Dynamic{URLs: min(max(end.URLs, 0), 1<<30)}
	switch end.Stopped {
	case "":
	case report.StoppedTime:
		d.Partial = scans.JobFailTimeout
	case report.StoppedSpace:
		// /tmp is part of the job's memory.
		d.Partial = scans.JobFailOutOfMemory
	case report.StoppedError:
		d.Partial = scans.JobFailToolError
	case report.StoppedSession:
		d.Partial = scans.JobFailSession
	case report.StoppedOutput:
		return nil, fmt.Errorf("%w: there are more findings than fit", scans.ErrOutputTooLarge)
	default:
		return nil, errors.New("zap output has an unknown end")
	}
	if s := target.SignIn; end.SignIn != nil {
		if s == nil || end.SignIn.Status == engine.Passed {
			return nil, errors.New("zap output has an unknown end")
		}
		if err := end.SignIn.Verify(engine.Steps(s.Config.Method, s.Config.Settings), s.Hide); err != nil {
			return nil, err
		}
		end.SignIn.Picture = nil
		d.SignIn = end.SignIn
		return d, nil
	}
	if end.Unreached != "" {
		if !gatewayReason.MatchString(end.Unreached) {
			return nil, errors.New("zap output has an unknown end")
		}
		d.Unreached = end.Unreached
		return d, nil
	}
	for _, id := range end.Rules {
		if r, ok := t.rules.byID[id]; ok && (r.passive || target.Full) {
			d.Rules = append(d.Rules, strconv.Itoa(id))
		}
	}
	return d, nil
}

var (
	method      = regexp.MustCompile(`^[A-Z]{1,32}$`)
	confidences = []string{"high", "medium", "low"}
)

// finding checks one finding of the output, and says why it is dropped. The
// key is what makes it different from the others of the job.
func (t *tool) finding(target *scans.Target, f report.Finding) (out scans.Finding, key, dropped string) {
	r, ok := t.rules.byID[f.Rule]
	switch {
	case !ok || (!r.passive && !target.Full):
		return out, "", "rule not allowed"
	case !method.MatchString(f.Method) || !slices.Contains(confidences, f.Confidence):
		return out, "", "bad method or confidence"
	}
	hide := func(s string) string { return s }
	if target.SignIn != nil {
		hide = target.SignIn.Hide.Hide
	}
	loc, ok := locate(target, hide(f.URL))
	if !ok {
		return out, "", "outside the scope"
	}
	request, asked := message(f.Request, hide)
	response, answered := message(f.Response, hide)
	h := &scans.HTTP{
		Method: f.Method, URL: loc.Text, Passive: r.passive,
		Param:    report.Cut(report.Text(hide(f.Param)), report.MaxParam),
		Unsure:   f.Unsure && target.SignIn != nil,
		Evidence: report.Cut(report.HideIn(report.Text(hide(f.Evidence)), slices.Concat(asked, answered)), report.MaxEvidence),
		Request:  request, Response: response,
	}
	for _, raw := range f.URLs[:min(len(f.URLs), report.MaxURLs)] {
		if u, ok := locate(target, hide(raw)); ok && u.Host == loc.Host && !slices.Contains(h.URLs, u.Text) {
			h.URLs = append(h.URLs, u.Text)
		}
	}
	if !slices.Contains(h.URLs, loc.Text) {
		h.URLs = append([]string{loc.Text}, h.URLs[:min(len(h.URLs), report.MaxURLs-1)]...)
	}
	h.URLTotal = min(max(f.URLTotal, len(h.URLs)), 1<<30)
	key = fmt.Sprintf("%d %q %q", r.ID, loc.HostPort(), h.Param)
	if !r.passive {
		key += fmt.Sprintf(" %s %q", h.Method, loc.Page())
	}
	return scans.Finding{
		Category: scans.CategoryDAST, ToolVersion: Version, RuleID: strconv.Itoa(r.ID),
		Title: r.Title, Description: r.Description, CWE: []int{r.CWE}, OWASP: r.owasp, Confidence: f.Confidence,
		CVSS31Vector: r.v31.Vector, CVSS31Score: r.v31.Score, CVSS40Vector: r.v40.Vector, CVSS40Score: r.v40.Score,
		HTTP: h,
	}, key, ""
}

func locate(target *scans.Target, raw string) (scope.Location, bool) {
	l, ok := scope.Locate(raw)
	return l, ok && target.Scope.Check(l.Host, l.Escaped) == nil
}

func message(m report.Message, hide func(string) string) (scans.HTTPMessage, []string) {
	m.Text = hide(m.Text)
	m, secrets := m.Clean()
	out := scans.HTTPMessage{Text: m.Text, Cut: m.Cut}
	if m.BinaryType != "" && m.BinarySize > 0 {
		out.BinaryType, out.BinarySize = m.BinaryType, m.BinarySize
	}
	return out, secrets
}

// Codes implements scans.SignsIn.
func (t *tool) Codes(output []byte) []int64 { return report.Codes(output) }

// Progress implements scans.Watched.
func (t *tool) Progress(output []byte) (scans.Progress, bool) {
	p, session, ok := report.Last(output)
	if !ok || !slices.Contains([]report.Phase{report.SigningIn, report.Crawling, report.Passive, report.Active}, p.Phase) || p.URLs < 0 {
		return scans.Progress{}, false
	}
	out := scans.Progress{Phase: string(p.Phase), URLs: min(p.URLs, 1<<30)}
	if session != nil {
		if s, ok := session.Verify(time.Now()); ok {
			out.Session = &s
		}
	}
	return out, true
}
