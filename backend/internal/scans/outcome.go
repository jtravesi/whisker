package scans

import (
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on a finding's fields, as the findings table checks them.
const (
	MaxToolVersion = 64
	MaxRuleID      = 128
	MaxTitle       = 200
	MaxDescription = 4000
	MaxCWEs        = 16
	MaxFilePath    = 1024
	MaxSnippet     = 4096
	// MaxContextLines is for each side, and MaxContextLine for each line.
	MaxContextLines = 10
	MaxContextLine  = 1024
	MaxPackage      = 256
	MaxVersion      = 128
	MaxFixed        = 512
	MaxSecretType   = 128
	MaxURL          = 2048
	MaxParam        = 256
	MaxEvidence     = 1024
	MaxMessage      = 16 << 10
	MaxURLs         = 500
	// MaxFlowSteps is between the source and the sink of a value's path. Its
	// code has the limit of the lines around, and its parameters MaxParam.
	MaxFlowSteps  = 20
	MaxFlowParams = 10
)

var (
	ecosystem   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	owaspID     = regexp.MustCompile(`^A(0[1-9]|10):2025$`)
	httpMethod  = regexp.MustCompile(`^[A-Z]{1,32}$`)
	confidences = []string{"high", "medium", "low"}
)

// CheckOutcome reports what in an outcome the database would refuse. The
// scheduler checks every outcome; adapters use it in their tests.
func CheckOutcome(out Outcome) error {
	if f := out.Files; f != nil {
		for _, n := range []int{f.Scanned, f.Skipped, f.Errored} {
			if n < 0 || n > math.MaxInt32 {
				return fmt.Errorf("file count %d out of range", n)
			}
		}
	}
	if m := out.Manifests; m != nil && (*m < 0 || *m > math.MaxInt32) {
		return fmt.Errorf("manifest count %d out of range", *m)
	}
	if out.Routes != nil {
		if err := checkRoutes(*out.Routes); err != nil {
			return err
		}
	}
	for i, f := range out.Findings {
		if err := checkFinding(f); err != nil {
			return fmt.Errorf("finding %d (%s): %w", i, f.RuleID, err)
		}
	}
	return nil
}

func checkText(name, v string, minLen, maxLen int) error {
	n := utf8.RuneCountInString(v)
	switch {
	case !utf8.ValidString(v) || strings.ContainsRune(v, 0):
		return fmt.Errorf("%s is not valid text", name)
	case n < minLen || n > maxLen:
		return fmt.Errorf("%s has %d characters, want %d to %d", name, n, minLen, maxLen)
	}
	return nil
}

func checkFinding(f Finding) error {
	text := checkText
	if err := errors.Join(
		text("tool version", f.ToolVersion, 1, MaxToolVersion),
		text("rule ID", f.RuleID, 1, MaxRuleID),
		text("title", f.Title, 1, MaxTitle),
		text("description", f.Description, 0, MaxDescription),
		text("CVSS 3.1 vector", f.CVSS31Vector, 1, 200),
		text("CVSS 4.0 vector", f.CVSS40Vector, 1, 300),
		text("file", f.File, 0, MaxFilePath),
		text("snippet", f.Snippet, 0, MaxSnippet),
	); err != nil {
		return err
	}
	switch {
	case (f.File == "") != (f.Category == CategoryDAST):
		return errors.New("a file is for code, and only for code")
	case (f.HTTP != nil) != (f.Category == CategoryDAST):
		return errors.New("an HTTP location is for dynamic scans only")
	case len(f.File) > MaxFilePath:
		return errors.New("file path too long")
	case len(f.Snippet) > MaxSnippet:
		return errors.New("snippet too long")
	case len(f.CWE) == 0 || len(f.CWE) > MaxCWEs:
		return errors.New("needs 1 to 16 CWEs")
	case slices.ContainsFunc(f.CWE, func(c int) bool { return c <= 0 || c > math.MaxInt32 }):
		return errors.New("bad CWE")
	case f.OWASP != "" && !owaspID.MatchString(f.OWASP):
		return errors.New("bad OWASP category")
	case !slices.Contains(confidences, f.Confidence):
		return errors.New("bad confidence")
	case !strings.HasPrefix(f.CVSS31Vector, "CVSS:3.1/") || !strings.HasPrefix(f.CVSS40Vector, "CVSS:4.0/"):
		return errors.New("bad CVSS vector")
	case !score(f.CVSS31Score) || !score(f.CVSS40Score):
		return errors.New("CVSS score out of range")
	}
	if c := f.Context; c != nil {
		if f.Category != CategorySAST || len(c.Before) > MaxContextLines || len(c.After) > MaxContextLines || len(c.Before) >= f.StartLine {
			return errors.New("bad lines around the code")
		}
		for _, l := range slices.Concat(c.Before, c.After) {
			if err := text("line around the code", l, 0, MaxContextLine); err != nil || strings.Contains(l, "\n") {
				return errors.Join(errors.New("bad line around the code"), err)
			}
		}
	}
	if f.Flow != nil {
		if f.Category != CategorySAST {
			return errors.New("the path of a value is for code only")
		}
		if err := checkFlow(*f.Flow, text); err != nil {
			return fmt.Errorf("path of the value: %w", err)
		}
	}
	// Each category has its own location and nothing of the others.
	lines := f.StartLine >= 1 && f.EndLine >= f.StartLine && f.EndLine <= math.MaxInt32
	noCode := f.StartCol == 0 && f.EndCol == 0 && f.Snippet == ""
	switch f.Category {
	case CategorySAST:
		if !lines || f.StartCol < 1 || f.EndCol < 1 || f.StartCol > math.MaxInt32 || f.EndCol > math.MaxInt32 ||
			f.Dependency != nil || f.SecretType != "" {
			return errors.New("bad code location")
		}
	case CategorySCA:
		d := f.Dependency
		if d == nil || !noCode || f.StartLine != 0 || f.EndLine != 0 || f.SecretType != "" || !ecosystem.MatchString(d.Ecosystem) {
			return errors.New("bad dependency location")
		}
		return errors.Join(
			text("package", d.Package, 1, MaxPackage),
			text("installed version", d.InstalledVersion, 1, MaxVersion),
			text("fixed version", d.FixedVersion, 0, MaxFixed),
		)
	case CategorySecrets:
		if !lines || !noCode || f.Dependency != nil {
			return errors.New("bad secret location")
		}
		return text("secret type", f.SecretType, 1, MaxSecretType)
	case CategoryDAST:
		if !noCode || f.StartLine != 0 || f.EndLine != 0 || f.Dependency != nil || f.SecretType != "" {
			return errors.New("bad HTTP location")
		}
		return checkHTTP(*f.HTTP, text)
	default:
		return errors.New("bad category")
	}
	return nil
}

func checkFlow(w Flow, text func(name, v string, minLen, maxLen int) error) error {
	last := len(w.Steps) - 1
	if last < 1 || last > MaxFlowSteps+1 || len(w.Params) > MaxFlowParams {
		return errors.New("bad number of steps or parameters")
	}
	for i, s := range w.Steps {
		kind := StepMiddle
		switch i {
		case 0:
			kind = StepSource
		case last:
			kind = StepSink
		}
		if s.Kind != kind || !CleanPath(s.File) || s.Line < 1 || s.Line > math.MaxInt32 || strings.Contains(s.Code, "\n") {
			return fmt.Errorf("bad step %d", i)
		}
		if err := text("code of a step", s.Code, 0, MaxContextLine); err != nil {
			return err
		}
	}
	for _, p := range w.Params {
		if err := checkParam(p); err != nil {
			return err
		}
	}
	return nil
}

func checkParam(p FlowParam) error {
	if !slices.Contains(ParamPlaces, p.Place) {
		return errors.New("bad place of a parameter")
	}
	return checkText("parameter", p.Name, 1, MaxParam)
}

func checkHTTP(h HTTP, text func(name, v string, minLen, maxLen int) error) error {
	if !httpMethod.MatchString(h.Method) {
		return errors.New("bad method")
	}
	if len(h.URLs) == 0 || len(h.URLs) > MaxURLs || h.URLTotal < len(h.URLs) || h.URLTotal > math.MaxInt32 {
		return errors.New("bad list of URLs")
	}
	errs := []error{
		text("URL", h.URL, 1, MaxURL), text("parameter", h.Param, 0, MaxParam), text("evidence", h.Evidence, 0, MaxEvidence),
	}
	for _, u := range h.URLs {
		errs = append(errs, text("affected URL", u, 1, MaxURL))
	}
	for _, m := range []HTTPMessage{h.Request, h.Response} {
		errs = append(errs, text("message", m.Text, 0, MaxMessage), text("binary type", m.BinaryType, 0, 128))
		if len(m.Text) > MaxMessage || m.BinarySize < 0 || (m.BinarySize > 0) != (m.BinaryType != "") {
			errs = append(errs, errors.New("bad message"))
		}
	}
	return errors.Join(errs...)
}

// CleanPath reports whether p, from a tool's output, is a clean path
// relative to the code root, inside it and with no control characters
// (F-004: other results are dropped).
func CleanPath(p string) bool {
	if p == "" || len(p) > MaxFilePath || !utf8.ValidString(p) ||
		path.IsAbs(p) || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return false
	}
	// The extractor refuses such names too (F-003): they cannot hide a
	// file from the scan, only make its path misleading.
	return !strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) })
}

func score(s float64) bool { return s >= 0 && s <= 10 && !math.IsNaN(s) }
