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
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

const (
	// Name is the tool's name in scans (the ScanTool enum).
	Name = "opengrep"
	// Version is the Opengrep release in the image. It must match
	// OPENGREP_VERSION in tools/opengrep/Dockerfile (a test checks it).
	Version = "2.2.0"
	// RulesPath is where the image holds the project's rules.
	RulesPath = "/rules"
	// Snippet caps (F-004: a code snippet capped in lines and bytes).
	MaxSnippetLines = 20
	MaxSnippetBytes = 2048
	// pids bounds the job's processes and threads.
	pids = 256
	// maxStderr is what is kept of Opengrep's log, for the worker log.
	maxStderr = 64 << 10
)

// excluded are folders of third-party or generated code that are never
// scanned. Ignore files in the uploaded code (.semgrepignore, .gitignore)
// and nosem comments are not honoured: the uploaded code does not decide
// what is scanned or reported.
var excluded = []string{".git", "node_modules", "bower_components", "vendor", ".venv", "venv", "site-packages"}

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
func (t *Tool) Spec(job scans.ToolJob) jobs.Spec {
	cpus := max(t.cfg.NanoCPUs/1e9, 1)
	// A rule on one file stops at three quarters of the job's memory,
	// shared between the --jobs processes, so a pathological file fails
	// alone (counted as a file with errors) instead of the whole job.
	ruleMemMiB := max(t.cfg.MemoryBytes*3/4/cpus>>20, 64)
	cmd := []string{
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
	for _, e := range excluded {
		cmd = append(cmd, "--exclude", e)
	}
	cmd = append(cmd, scans.CodePath)
	return jobs.Spec{
		Image:      t.cfg.Image,
		Entrypoint: []string{"/usr/local/bin/opengrep"},
		Cmd:        cmd,
		Mounts:     []jobs.Mount{{Volume: job.CodeVolume, Target: scans.CodePath, ReadOnly: true}},
		Limits: jobs.Limits{
			NanoCPUs: t.cfg.NanoCPUs, MemoryBytes: t.cfg.MemoryBytes, Pids: pids, Timeout: t.cfg.Timeout,
		},
		MaxStdout:   t.cfg.MaxOutputBytes,
		MaxStderr:   maxStderr,
		LogMaxBytes: LogMaxBytes(t.cfg.MaxOutputBytes),
	}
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

type position struct {
	Line int64 `json:"line"`
	Col  int64 `json:"col"`
}

type result struct {
	CheckID string   `json:"check_id"`
	Path    string   `json:"path"`
	Start   position `json:"start"`
	End     position `json:"end"`
	Extra   struct {
		Lines string `json:"lines"`
	} `json:"extra"`
}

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
	// Unmarshal, not a Decoder: no second copy of up to MaxOutputBytes, and
	// trailing data is refused.
	var out output
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return scans.Outcome{}, fmt.Errorf("decode opengrep output: %w", err)
	}
	if out.Version == nil {
		return scans.Outcome{}, errors.New("decode opengrep output: no version")
	}
	if len(out.Results) > scans.MaxFindings {
		return scans.Outcome{}, fmt.Errorf("%w: %d results", scans.ErrOutputTooLarge, len(out.Results))
	}
	log := t.logger.With("scan_id", job.ScanID, "job_id", job.ID)
	findings := make([]scans.Finding, 0, len(out.Results))
	dropped := map[string]int{}
	for _, r := range out.Results {
		f, reason := t.finding(r)
		if reason != "" {
			dropped[reason]++
			continue
		}
		findings = append(findings, f)
	}
	for reason, n := range dropped {
		log.WarnContext(ctx, "opengrep results dropped", "reason", reason, "count", n)
	}
	return scans.Outcome{Findings: findings, Files: files(out)}, nil
}

// files counts the scanned files, the files that had errors and the other
// skipped files (too large, excluded...).
func files(out output) *scans.Files {
	errored := map[string]bool{}
	for _, e := range out.Errors {
		if e.Path != nil && *e.Path != "" {
			errored[*e.Path] = true
		}
	}
	skipped := map[string]bool{}
	for _, s := range out.Paths.Skipped {
		if !errored[s.Path] {
			skipped[s.Path] = true
		}
	}
	clamp := func(n int) int { return min(n, math.MaxInt32) }
	return &scans.Files{Scanned: clamp(len(out.Paths.Scanned)), Skipped: clamp(len(skipped)), Errored: clamp(len(errored))}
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
		ToolVersion: Version, RuleID: rule.ID, Title: rule.Title, Description: rule.Description,
		CWE: append([]int(nil), rule.CWE...), OWASP: rule.OWASP, Confidence: rule.Confidence,
		CVSS31Vector: rule.CVSS31.Vector, CVSS31Score: rule.CVSS31.Score,
		CVSS40Vector: rule.CVSS40.Vector, CVSS40Score: rule.CVSS40.Score,
		File:      file,
		StartLine: int(r.Start.Line), StartCol: int(r.Start.Col),
		EndLine: int(r.End.Line), EndCol: int(r.End.Col),
		Snippet: Snippet(r.Extra.Lines),
	}, ""
}

// relPath returns p relative to the code root, if p is a clean path inside
// it with no control characters (F-004: results whose path is absolute,
// contains ".." or lies outside the code root are dropped).
func relPath(p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, scans.CodePath+"/")
	if !ok || rel == "" || len(rel) > scans.MaxFilePath || !utf8.ValidString(rel) ||
		path.IsAbs(rel) || path.Clean(rel) != rel || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") || strings.HasSuffix(rel, "/..") {
		return "", false
	}
	for _, r := range rel {
		// The extractor refuses such names too (F-003): they cannot hide
		// a file from the scan, only make its path misleading.
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return "", false
		}
	}
	return rel, true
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
