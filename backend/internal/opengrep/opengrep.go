// Package opengrep is the scan tool adapter for Opengrep (F-004): it builds
// the sandboxed job that runs the project's rules over the extracted code
// and turns Opengrep's JSON output, which is untrusted (SEC-15), into
// normalised findings. Finding metadata comes from the embedded rule
// tables (rules.gen.json), never from the output.
package opengrep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/opengrep/codelines"
	"github.com/jtravesi/whisker/backend/internal/opengrep/routes"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

const (
	// Name is the tool's name in scans (the ScanTool enum).
	Name = "opengrep"
	// Version is the Opengrep release in the image. It must match
	// OPENGREP_VERSION in tools/opengrep/Dockerfile (a test checks it).
	Version = "2.2.0"
	// RulesPath is where the image holds the generic rules, and FlowRulesPath
	// those that follow a value from the request.
	RulesPath     = "/rules/generic"
	FlowRulesPath = "/rules/express"
	// Snippet caps (F-004: a code snippet capped in lines and bytes).
	MaxSnippetLines = 20
	MaxSnippetBytes = 2048
	// pids bounds the job's processes and threads.
	pids = 256
	// maxStderr is what is kept of Opengrep's log, for the worker log.
	maxStderr = 64 << 10
)

// Excluded are folders of third-party or generated code that no tool
// scans. Ignore files in the uploaded code (.semgrepignore, .gitignore)
// and nosem comments are not honoured: the uploaded code does not decide
// what is scanned or reported.
var Excluded = []string{".git", "node_modules", "bower_components", "vendor", ".venv", "venv", "site-packages"}

// Config holds the job's image and limits.
type Config struct {
	Image          string
	Timeout        time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	MaxOutputBytes int
	// FileTimeout bounds one rule on one file; MaxFileBytes skips larger
	// files.
	FileTimeout  time.Duration
	MaxFileBytes int64
}

// Tool is the Opengrep adapter. It implements scans.Tool.
type Tool struct {
	cfg    Config
	rules  Rules
	logger *slog.Logger
}

var _ scans.Tool = (*Tool)(nil)

// New returns the adapter with the embedded rules.
func New(cfg Config, logger *slog.Logger) (*Tool, error) {
	rules, err := LoadRules()
	if err != nil {
		return nil, err
	}
	return newTool(cfg, rules, logger)
}

func newTool(cfg Config, rules Rules, logger *slog.Logger) (*Tool, error) {
	if cfg.Image == "" || cfg.Timeout <= 0 || cfg.MemoryBytes <= 0 || cfg.NanoCPUs <= 0 ||
		cfg.MaxOutputBytes <= 0 || cfg.FileTimeout <= 0 || cfg.MaxFileBytes <= 0 {
		return nil, errors.New("opengrep: image and limits are required")
	}
	return &Tool{cfg: cfg, rules: rules, logger: logger}, nil
}

// Name implements scans.Tool.
func (t *Tool) Name() string { return Name }

// Timeout implements scans.Tool.
func (t *Tool) Timeout() time.Duration { return t.cfg.Timeout }

// Spec implements scans.Tool.
func (t *Tool) Spec(job scans.ToolJob) (jobs.Spec, error) {
	cpus := max(t.cfg.NanoCPUs/1e9, 1)
	// A rule on one file stops at three quarters of the job's memory,
	// shared between the --jobs processes, so a pathological file fails
	// alone (counted as a file with errors) instead of the whole job.
	ruleMemMiB := max(t.cfg.MemoryBytes*3/4/cpus>>20, 64)
	cmd := []string{
		// For opengrepscan; the rest is for Opengrep.
		"-root", scans.CodePath, "-timeout", t.cfg.Timeout.String(),
		"-max-output", strconv.Itoa(t.cfg.MaxOutputBytes),
		// It is in memory while Opengrep still runs, up to three times.
		"-max-kept", strconv.FormatInt(t.cfg.MemoryBytes/32, 10),
		"-flow-rules", FlowRulesPath,
		"-flow-memory", strconv.FormatInt(max(t.cfg.MemoryBytes*3/4>>20, 64), 10), "--",
		"scan", "--json", "--verbose",
		"--config", RulesPath,
		// The rule IDs as written, without the config path prefix.
		"--no-rewrite-rule-ids",
		// novcs project at the code root: .gitignore is not consulted and
		// no git command runs (it would need a writable /tmp).
		"--project-root", scans.CodePath,
		"--x-ignore-semgrepignore-files",
		"--disable-nosem",
		"--exclude-minified-files",
		"--timeout", strconv.FormatFloat(t.cfg.FileTimeout.Seconds(), 'f', -1, 64),
		"--max-target-bytes", strconv.FormatInt(t.cfg.MaxFileBytes, 10),
		"--max-memory", strconv.FormatInt(ruleMemMiB, 10),
		"--max-lines-per-finding", strconv.Itoa(MaxSnippetLines),
		"--jobs", strconv.FormatInt(cpus, 10),
	}
	for _, e := range Excluded {
		cmd = append(cmd, "--exclude", e)
	}
	cmd = append(cmd, scans.CodePath)
	return jobs.Spec{
		Image:      t.cfg.Image,
		Entrypoint: []string{"/usr/local/bin/opengrepscan"},
		Cmd:        cmd,
		Mounts:     []jobs.Mount{{Volume: job.CodeVolume, Target: scans.CodePath, ReadOnly: true}},
		Limits: jobs.Limits{
			NanoCPUs: t.cfg.NanoCPUs, MemoryBytes: t.cfg.MemoryBytes, Pids: pids, Timeout: t.cfg.Timeout,
		},
		MaxStdout:   t.cfg.MaxOutputBytes,
		MaxStderr:   maxStderr,
		LogMaxBytes: LogMaxBytes(t.cfg.MaxOutputBytes),
	}, nil
}

// stderrLogBytes is the room left in the log for Opengrep's stderr, which
// with --verbose lists every skipped file (about 100 bytes each).
const stderrLogBytes = 32 << 20

// LogMaxBytes is the log a job keeps for an output cap. The daemon stores
// output JSON-encoded, with `<`, `>` and `&` as \u003c and the like, so the
// log may need six times the output, plus a header per 16 KiB line chunk.
// Past this size the start of the output is lost and Parse reports the
// output as too large, which an output under the cap must never cause.
func LogMaxBytes(maxOutput int) int64 {
	return 6*int64(maxOutput) + int64(maxOutput)/32 + stderrLogBytes
}

// output is the part of Opengrep's JSON output the adapter reads.
type output struct {
	Version *string  `json:"version"`
	Results []result `json:"results"`
	Errors  []struct {
		Path *string `json:"path"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
		Skipped []struct {
			Path string `json:"path"`
		} `json:"skipped"`
	} `json:"paths"`
}

type result = codelines.Result

// header starts Opengrep's JSON output, and nothing else in it: string
// values in the output escape their quotes. Output that does not start
// with it lost its start to the daemon's log rotation.
var header = []byte(`{"version":`)

// Parse implements scans.Tool. Results with an unknown rule, a path
// outside the code root or a bad position are dropped and logged.
func (t *Tool) Parse(ctx context.Context, job scans.ToolJob, res jobs.Result) (scans.Outcome, error) {
	if res.ExitCode != 0 {
		return scans.Outcome{}, fmt.Errorf("opengrep exited with code %d", res.ExitCode)
	}
	if len(res.Stdout) == 0 {
		return scans.Outcome{}, errors.New("opengrep wrote no output")
	}
	if !bytes.HasPrefix(res.Stdout, header) {
		return scans.Outcome{}, fmt.Errorf("%w: the start of the output was rotated away", scans.ErrOutputTooLarge)
	}
	parts := codelines.Split(res.Stdout)
	// Unmarshal, not a Decoder: no second copy of up to MaxOutputBytes, and
	// trailing data is refused.
	var out output
	if err := json.Unmarshal(parts.Tool, &out); err != nil {
		return scans.Outcome{}, fmt.Errorf("decode opengrep output: %w", err)
	}
	if out.Version == nil {
		return scans.Outcome{}, errors.New("decode opengrep output: no version")
	}
	log := t.logger.With("scan_id", job.ScanID, "job_id", job.ID)
	if len(out.Results) > scans.MaxFindings {
		return scans.Outcome{}, fmt.Errorf("%w: %d results", scans.ErrOutputTooLarge, len(out.Results))
	}
	flows := codelines.Flows{}
	if parts.Flows != nil {
		var err error
		if flows, err = codelines.ReadFlows(parts.Flows); err != nil {
			log.WarnContext(ctx, "the results of the rules that follow values are not valid", "error", err)
			flows = codelines.Flows{}
		}
	}
	numbered := len(out.Results) + len(flows.Results)
	if numbered > scans.MaxFindings {
		// They are an extra: the rest of the job is still good.
		log.WarnContext(ctx, "too many results of the rules that follow values", "count", len(flows.Results))
		flows.Results, flows.Done = nil, false
	}
	out.Results = append(out.Results, flows.Results...)
	var around map[int]codelines.Around
	if parts.Around != nil {
		var err error
		if around, err = codelines.Read(parts.Around, numbered); err != nil {
			log.WarnContext(ctx, "the lines around the opengrep results are not valid", "error", err)
			around = nil
		}
	}
	findings := make([]scans.Finding, 0, len(out.Results))
	badFlows := 0
	dropped := map[string]int{}
	for i, r := range out.Results {
		f, reason := t.finding(r)
		if reason != "" {
			dropped[reason]++
			continue
		}
		if r.Flow != nil {
			if f.Flow = flow(*r.Flow); f.Flow == nil {
				badFlows++
			}
		}
		if a, ok := around[i]; ok {
			c := scans.CodeContext{Before: codelines.Clean(a.Before), After: codelines.Clean(a.After)}
			if len(c.Before) < f.StartLine {
				f.Context = &c
			}
		}
		findings = append(findings, f)
	}
	for reason, n := range dropped {
		log.WarnContext(ctx, "opengrep results dropped", "reason", reason, "count", n)
	}
	if badFlows > 0 {
		log.WarnContext(ctx, "opengrep results kept without the path of their value, which is not valid", "count", badFlows)
	}
	counts, unanalysed := files(out, flows.Failed)
	incomplete := false
	for _, p := range out.Paths.Scanned {
		if flows.Done || !codelines.HasFlows(p) {
			continue
		}
		// What only those rules can find may still be there.
		incomplete = true
		if rel, ok := relPath(p); ok {
			unanalysed = append(unanalysed, rel)
		}
	}
	var list *scans.Routes
	if parts.Routes != nil {
		found, err := routes.Read(parts.Routes)
		if err != nil {
			log.WarnContext(ctx, "the routes of the code are not valid", "error", err)
		} else {
			var bad int
			if list, bad = codeRoutes(found); bad > 0 {
				log.WarnContext(ctx, "routes of the code dropped, as they are not valid", "count", bad)
			}
		}
	}
	return scans.Outcome{
		Findings: t.merge(findings), Files: counts, Unanalysed: unanalysed, FlowsIncomplete: incomplete, Routes: list,
	}, nil
}

// codeRoutes normalises the routes of the code, without those that are not
// valid. It also returns how many these are.
func codeRoutes(found routes.Found) (*scans.Routes, int) {
	out := &scans.Routes{Total: min(found.Total, math.MaxInt32), Resolved: min(found.Resolved, math.MaxInt32), Partial: found.Partial}
	places := func(ps []routes.Place) ([]scans.CodeLines, bool) {
		all := make([]scans.CodeLines, len(ps))
		for i, p := range ps {
			if !scans.CleanPath(p.File) || p.From < 1 || p.To < p.From || p.To > math.MaxInt32 {
				return nil, false
			}
			all[i] = scans.CodeLines{File: p.File, From: int(p.From), To: int(p.To)}
		}
		return all, len(ps) <= scans.MaxRoutePlaces
	}
	for _, r := range found.Routes {
		code, ok := places(r.Code)
		texts, ok2 := places(r.Texts)
		if !ok || !ok2 || r.Line < 1 || r.Line > math.MaxInt32 {
			continue
		}
		next := scans.Route{
			Method: r.Method, Path: strings.ReplaceAll(strings.ToValidUTF8(r.Path, "\uFFFD"), "\x00", ""),
			File: r.File, Line: int(r.Line), Reason: r.Reason, Code: code, Texts: texts,
		}
		for _, p := range r.Params {
			if len(next.Params) < scans.MaxRouteParams && codelines.ValidParam(codelines.Param(p)) {
				next.Params = append(next.Params, scans.FlowParam{Name: p.Name, Place: p.In})
			}
		}
		if scans.CheckRoute(next) == nil {
			out.List = append(out.List, next)
		}
	}
	return out, len(found.Routes) - len(out.List)
}

// OutOfMemoryOK implements scans.MemoryTolerant: the rules that follow values
// are an extra, so losing them for lack of memory does not fail the job.
func (t *Tool) OutOfMemoryOK(res jobs.Result) bool {
	if res.ExitCode != 0 {
		return false
	}
	parts := codelines.Split(res.Stdout)
	if parts.Flows == nil {
		return false
	}
	f, err := codelines.ReadFlows(parts.Flows)
	return err == nil && f.FirstInMemory && !f.Done
}

// merge leaves one finding where a rule that follows values and another one
// see the same flaw: the same class, in the same code. It is the first one,
// which says more, but it stays the vulnerability of the other, with its
// triage (F-011).
func (t *Tool) merge(fs []scans.Finding) []scans.Finding {
	type place struct{ file, class string }
	plain := map[place][]int{}
	for i, f := range fs {
		if r := t.rules[f.RuleID]; !r.Flow {
			k := place{f.File, r.VulnClass}
			plain[k] = append(plain[k], i)
		}
	}
	gone := map[int]bool{}
	for i := range fs {
		r := t.rules[fs[i].RuleID]
		if !r.Flow {
			continue
		}
		// Of several calls, one inside another, the innermost.
		same := -1
		for _, j := range plain[place{fs[i].File, r.VulnClass}] {
			if !gone[j] && overlap(fs[i], fs[j]) && !nested(fs[j], fs[i]) && (same < 0 || inner(fs[j], fs[same])) {
				same = j
			}
		}
		if same >= 0 {
			g := fs[same]
			fs[i].SameAs = &scans.Identity{RuleID: g.RuleID, Snippet: g.Snippet, Line: g.StartLine, Col: g.StartCol}
			gone[same] = true
		}
	}
	out := make([]scans.Finding, 0, len(fs)-len(gone))
	for i, f := range fs {
		if !gone[i] {
			out = append(out, f)
		}
	}
	return out
}

func before(line, col, line2, col2 int) bool { return line < line2 || line == line2 && col < col2 }

// overlap says whether two findings of a file share some code.
func overlap(a, b scans.Finding) bool {
	return before(a.StartLine, a.StartCol, b.EndLine, b.EndCol) && before(b.StartLine, b.StartCol, a.EndLine, a.EndCol)
}

// inner says whether a starts after b, or ends before it from the same place.
func inner(a, b scans.Finding) bool {
	if a.StartLine == b.StartLine && a.StartCol == b.StartCol {
		return before(a.EndLine, a.EndCol, b.EndLine, b.EndCol)
	}
	return before(b.StartLine, b.StartCol, a.StartLine, a.StartCol)
}

// nested says whether a function starts between the start of a call and a
// flaw in it: the flaw is then in the function that the call gets, such as
// its callback, and not in the call. Of what is not in the snippet, it is not
// known, and two flaws are better than the triage of the wrong one.
func nested(call, flaw scans.Finding) bool {
	if !before(call.StartLine, call.StartCol, flaw.StartLine, flaw.StartCol) {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(call.Snippet, "\n"), "\n")
	last := flaw.StartLine - call.StartLine
	if last >= len(lines) || flaw.StartCol-1 > len(lines[last]) {
		return true
	}
	lines = lines[:last+1]
	lines[last] = lines[last][:flaw.StartCol-1]
	lines[0] = lines[0][min(call.StartCol-1, len(lines[0])):]
	text := strings.Join(lines, "\n")
	return strings.Contains(text, "=>") || strings.Contains(text, "function")
}

// files counts the scanned files, the files that had errors, with those of the
// rules that follow values, and the other skipped files (too large,
// excluded...). It also lists the last two
// kinds, relative to the code root.
func files(out output, failed []string) (*scans.Files, []string) {
	errored := map[string]bool{}
	for _, e := range out.Errors {
		if e.Path != nil && *e.Path != "" {
			errored[*e.Path] = true
		}
	}
	for _, p := range failed {
		if _, ok := relPath(p); ok {
			errored[p] = true
		}
	}
	skipped := map[string]bool{}
	for _, s := range out.Paths.Skipped {
		if !errored[s.Path] {
			skipped[s.Path] = true
		}
	}
	var unanalysed []string
	for _, set := range []map[string]bool{errored, skipped} {
		for p := range set {
			if rel, ok := relPath(p); ok {
				unanalysed = append(unanalysed, rel)
			}
		}
	}
	clamp := func(n int) int { return min(n, math.MaxInt32) }
	return &scans.Files{Scanned: clamp(len(out.Paths.Scanned)), Skipped: clamp(len(skipped)), Errored: clamp(len(errored))}, unanalysed
}

// finding normalises one result, or says why it is dropped.
func (t *Tool) finding(r result) (scans.Finding, string) {
	rule, ok := t.rules[r.CheckID]
	if !ok {
		return scans.Finding{}, "unknown rule"
	}
	file, ok := relPath(r.Path)
	if !ok {
		return scans.Finding{}, "path outside the code root"
	}
	if r.Start.Line < 1 || r.Start.Col < 1 || r.End.Line < r.Start.Line || r.End.Col < 1 ||
		r.End.Line > math.MaxInt32 || r.Start.Col > math.MaxInt32 || r.End.Col > math.MaxInt32 {
		return scans.Finding{}, "bad position"
	}
	return scans.Finding{
		Category: scans.CategorySAST, ToolVersion: Version, RuleID: rule.ID, Title: rule.Title, Description: rule.Description,
		CWE: append([]int(nil), rule.CWE...), OWASP: rule.OWASP, Confidence: rule.Confidence,
		CVSS31Vector: rule.CVSS31.Vector, CVSS31Score: rule.CVSS31.Score,
		CVSS40Vector: rule.CVSS40.Vector, CVSS40Score: rule.CVSS40.Score,
		File:      file,
		StartLine: int(r.Start.Line), StartCol: int(r.Start.Col),
		EndLine: int(r.End.Line), EndCol: int(r.End.Col),
		Snippet: Snippet(r.Extra.Lines),
	}, ""
}

// flow normalises the path of a value, or returns nil if it is not valid.
func flow(w codelines.Flow) *scans.Flow {
	last := len(w.Steps) - 1
	if last < 1 || last > codelines.MaxSteps+1 {
		return nil
	}
	out := &scans.Flow{}
	for i, s := range w.Steps {
		kind, want := scans.StepMiddle, codelines.StepMiddle
		switch i {
		case 0:
			kind, want = scans.StepSource, codelines.StepSource
		case last:
			kind, want = scans.StepSink, codelines.StepSink
		}
		file, ok := relPath(s.Path)
		if !ok || s.Kind != want || s.Line < 1 || s.Line > math.MaxInt32 {
			return nil
		}
		code, _, _ := strings.Cut(s.Code, "\n")
		out.Steps = append(out.Steps, scans.FlowStep{Kind: kind, File: file, Line: int(s.Line), Code: codelines.Cut(code)})
	}
	for _, p := range w.Params {
		if len(out.Params) < codelines.MaxParams && codelines.ValidParam(p) {
			out.Params = append(out.Params, scans.FlowParam{Name: p.Name, Place: p.In})
		}
	}
	return out
}

// relPath returns p relative to the code root, if it is a clean path in it.
func relPath(p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, scans.CodePath+"/")
	return rel, ok && scans.CleanPath(rel)
}

// Snippet caps code from the scanned project to MaxSnippetLines lines and
// MaxSnippetBytes bytes of valid UTF-8 without NUL characters. It stays
// plain text: the UI escapes it (SEC-16).
func Snippet(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\x00", "")
	lines := strings.SplitAfter(s, "\n")
	if len(lines) > MaxSnippetLines {
		s = strings.Join(lines[:MaxSnippetLines], "")
	}
	if len(s) > MaxSnippetBytes {
		cut := MaxSnippetBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}
