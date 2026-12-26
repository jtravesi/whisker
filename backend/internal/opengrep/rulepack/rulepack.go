// Package rulepack checks the project's Opengrep rule packs (rules/ at the
// repository root) and extracts each rule's metadata (F-004, F-013). It
// runs at `make gen` time: the generator writes the result for the worker
// to embed, so the worker never trusts metadata from Opengrep's output.
package rulepack

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/jtravesi/whisker/backend/internal/scoring"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

// Limits on what a rule may carry.
const (
	maxTitle       = 120
	maxDescription = 2000
	maxRules       = 1000
	maxRuleFile    = 256 << 10
)

// Score is a CVSS vector and its base score.
type Score = scoring.Score

// Rule is one checked rule.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	CWE         []int    `json:"cwe"`
	OWASP       string   `json:"owasp"`
	VulnClass   string   `json:"vuln_class"`
	SinkType    string   `json:"sink_type"`
	Verifier    string   `json:"verifier"`
	Confidence  string   `json:"confidence"`
	CVSS31      Score    `json:"cvss_v3_1"`
	CVSS40      Score    `json:"cvss_v4_0"`
	Languages   []string `json:"languages"`
	// Flow: the rule follows a value from where it enters to where it does
	// harm.
	Flow bool `json:"flow,omitempty"`
	// File is the rule's file, relative to the rules root.
	File string `json:"file"`
}

type ruleFile struct {
	Rules []rawRule `yaml:"rules"`
}

type rawRule struct {
	ID        string         `yaml:"id"`
	Languages []string       `yaml:"languages"`
	Message   string         `yaml:"message"`
	Severity  string         `yaml:"severity"`
	Metadata  map[string]any `yaml:"metadata"`
	Mode      string         `yaml:"mode"`
	Options   map[string]any `yaml:"options"`
}

type metadata struct {
	Title      string   `yaml:"title"`
	CWE        []string `yaml:"cwe"`
	OWASP      string   `yaml:"owasp"`
	VulnClass  string   `yaml:"vuln_class"`
	SinkType   string   `yaml:"sink_type"`
	Verifier   string   `yaml:"verifier"`
	Confidence string   `yaml:"confidence"`
	CVSS31     string   `yaml:"cvss_v3_1"`
	CVSS40     string   `yaml:"cvss_v4_0"`
}

var (
	ruleID   = regexp.MustCompile(`^[a-z][a-z0-9-]{2,63}$`)
	slug     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	language = regexp.MustCompile(`^[a-z][a-z0-9+#-]{0,31}$`)
	// metavariable matches what Opengrep interpolates in a message.
	metavariable = regexp.MustCompile(`\$(\.\.\.)?[A-Z_]`)
	// forbidden matches rule keys that do not work in the sandbox.
	forbidden = regexp.MustCompile(`(?m)^[\s-]*metavariable-pattern\s*:`)
)

var (
	// flowOptions are what a taint rule needs to follow a value between
	// functions and files, and only through those that keep it. Without them
	// it would find less, or too much, in silence.
	flowOptions = []string{"taint_intrafile", "interfile", "taint_assume_safe_functions"}

	severities  = []string{"ERROR", "WARNING", "INFO"}
	confidences = []string{"high", "medium", "low"}
)

// flowDir is where the rules that follow values are.
const flowDir = "express/"

// Build reads every rule file (*.yaml, *.yml) under root and checks it:
// the required metadata, CWE IDs that view 1450 maps to the declared OWASP
// category, valid CVSS 3.1 and 4.0 vectors, unique IDs, and a test file
// next to every rule file. Rules come back sorted by ID.
func Build(root fs.FS, owasp *taxonomy.OWASP) ([]Rule, error) {
	files := map[string]bool{}
	var ruleFiles []string
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		files[p] = true
		if isRuleFile(p) {
			ruleFiles = append(ruleFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var rules []Rule
	seen := map[string]string{}
	var errs []error
	for _, p := range ruleFiles {
		if !hasTest(p, files) {
			errs = append(errs, fmt.Errorf("%s: no test file (same name, the code's extension)", p))
		}
		rs, err := readFile(root, p, owasp)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rs {
			if other, dup := seen[r.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: rule %s is also in %s", p, r.ID, other))
				continue
			}
			seen[r.ID] = p
			rules = append(rules, r)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, errors.New("no rules found")
	}
	if len(rules) > maxRules {
		return nil, fmt.Errorf("%d rules, over the limit of %d", len(rules), maxRules)
	}
	slices.SortFunc(rules, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return rules, nil
}

func isRuleFile(p string) bool {
	ext := path.Ext(p)
	return ext == ".yaml" || ext == ".yml"
}

func hasTest(p string, files map[string]bool) bool {
	base := strings.TrimSuffix(p, path.Ext(p))
	for f := range files {
		if strings.TrimSuffix(f, path.Ext(f)) == base && !isRuleFile(f) && path.Ext(f) != "" {
			return true
		}
	}
	return false
}

func readFile(root fs.FS, p string, owasp *taxonomy.OWASP) ([]Rule, error) {
	data, err := fs.ReadFile(root, p)
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleFile {
		return nil, fmt.Errorf("%s: over %d bytes", p, maxRuleFile)
	}
	if forbidden.Match(data) {
		// metavariable-pattern writes a temporary file, which fails on the
		// sandbox's read-only root filesystem: the rule would silently
		// stop matching.
		return nil, fmt.Errorf("%s: metavariable-pattern is not allowed (it needs a writable /tmp)", p)
	}
	var f ruleFile
	if err := yaml.Load(data, &f, yaml.WithUniqueKeys(true)); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("%s: no rules", p)
	}
	var out []Rule
	var errs []error
	for i, raw := range f.Rules {
		r, err := check(raw, owasp)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: rule %d (%q): %w", p, i+1, raw.ID, err))
			continue
		}
		r.File = p
		if r.Flow != strings.HasPrefix(p, flowDir) {
			errs = append(errs, fmt.Errorf("%s: rules with mode: taint go in %s, and only them", p, flowDir))
		}
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

func check(raw rawRule, owasp *taxonomy.OWASP) (Rule, error) {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !ruleID.MatchString(raw.ID) {
		bad("id must match %s", ruleID)
	}
	if len(raw.Languages) == 0 {
		bad("languages are required")
	}
	for _, l := range raw.Languages {
		if !language.MatchString(l) {
			bad("bad language %q", l)
		}
	}
	msg := strings.TrimSpace(raw.Message)
	switch {
	case msg == "" || len(msg) > maxDescription:
		bad("message is required, at most %d bytes", maxDescription)
	case metavariable.MatchString(msg):
		// The finding's description is the rule's message as written: it
		// never carries code from the scanned project.
		bad("message must not interpolate metavariables")
	}
	if !slices.Contains(severities, raw.Severity) {
		bad("severity must be one of %v", severities)
	}
	if raw.Metadata == nil {
		bad("metadata is required")
		return Rule{}, errors.Join(errs...)
	}
	md, err := decodeMetadata(raw.Metadata)
	if err != nil {
		bad("metadata: %v", err)
		return Rule{}, errors.Join(errs...)
	}
	r := Rule{
		ID: raw.ID, Title: strings.TrimSpace(md.Title), Description: msg, OWASP: md.OWASP,
		VulnClass: md.VulnClass, SinkType: md.SinkType, Verifier: md.Verifier, Confidence: md.Confidence,
		Languages: raw.Languages, Flow: raw.Mode == "taint",
	}
	if raw.Mode != "" && !r.Flow {
		bad("mode must be taint, or be left out")
	}
	for _, o := range flowOptions {
		if on, _ := raw.Options[o].(bool); on != r.Flow {
			bad("option %s goes with mode: taint, and only with it", o)
		}
	}
	if r.Title == "" || len(r.Title) > maxTitle {
		bad("title is required, at most %d bytes", maxTitle)
	}
	if _, ok := owasp.Category(md.OWASP); !ok {
		bad("owasp %q is not an OWASP Top 10:2025 category", md.OWASP)
	}
	if len(md.CWE) == 0 {
		bad("cwe is required")
	}
	for _, s := range md.CWE {
		n, ok := taxonomy.ParseCWE(s)
		if !ok {
			bad("bad CWE %q (want CWE-<n>)", s)
			continue
		}
		if slices.Contains(r.CWE, n) {
			bad("CWE-%d twice", n)
			continue
		}
		r.CWE = append(r.CWE, n)
		cat, ok := owasp.CategoryOf(n)
		switch {
		case !ok:
			bad("CWE-%d is not in CWE view 1450 (OWASP Top 10:2025)", n)
		case cat != md.OWASP:
			bad("CWE-%d maps to %s through CWE view 1450, not %s", n, cat, md.OWASP)
		}
	}
	if !slug.MatchString(md.VulnClass) {
		bad("vuln_class must match %s", slug)
	}
	if !slug.MatchString(md.SinkType) {
		bad("sink_type must match %s", slug)
	}
	if !slug.MatchString(md.Verifier) {
		bad("verifier must match %s, or be none", slug)
	}
	if !slices.Contains(confidences, md.Confidence) {
		bad("confidence must be one of %v", confidences)
	}
	if s, err := score(scoring.V31, md.CVSS31); err != nil {
		bad("cvss_v3_1: %v", err)
	} else {
		r.CVSS31 = s
	}
	if s, err := score(scoring.V40, md.CVSS40); err != nil {
		bad("cvss_v4_0: %v", err)
	} else {
		r.CVSS40 = s
	}
	return r, errors.Join(errs...)
}

// decodeMetadata decodes the metadata strictly: unknown keys are errors.
func decodeMetadata(m map[string]any) (metadata, error) {
	b, err := yaml.Dump(m)
	if err != nil {
		return metadata{}, err
	}
	var md metadata
	if err := yaml.Load(b, &md, yaml.WithKnownFields(), yaml.WithUniqueKeys(true)); err != nil {
		return metadata{}, err
	}
	return md, nil
}

// score parses a rule's vector, which must be written as it is stored: base
// metrics only, in their usual order.
func score(parse func(string) (Score, error), v string) (Score, error) {
	s, err := parse(v)
	if err != nil {
		return Score{}, err
	}
	if s.Vector != v {
		return Score{}, fmt.Errorf("write the base vector as %s", s.Vector)
	}
	return s, nil
}
