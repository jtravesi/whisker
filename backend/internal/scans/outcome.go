package scans

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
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
)

var (
	owaspID     = regexp.MustCompile(`^A(0[1-9]|10):2025$`)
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
	for i, f := range out.Findings {
		if err := checkFinding(f); err != nil {
			return fmt.Errorf("finding %d (%s): %w", i, f.RuleID, err)
		}
	}
	return nil
}

func checkFinding(f Finding) error {
	text := func(name, v string, minLen, maxLen int) error {
		n := utf8.RuneCountInString(v)
		switch {
		case !utf8.ValidString(v) || strings.ContainsRune(v, 0):
			return fmt.Errorf("%s is not valid text", name)
		case n < minLen || n > maxLen:
			return fmt.Errorf("%s has %d characters, want %d to %d", name, n, minLen, maxLen)
		}
		return nil
	}
	if err := errors.Join(
		text("tool version", f.ToolVersion, 1, MaxToolVersion),
		text("rule ID", f.RuleID, 1, MaxRuleID),
		text("title", f.Title, 1, MaxTitle),
		text("description", f.Description, 0, MaxDescription),
		text("CVSS 3.1 vector", f.CVSS31Vector, 1, 200),
		text("CVSS 4.0 vector", f.CVSS40Vector, 1, 300),
		text("file", f.File, 1, MaxFilePath),
		text("snippet", f.Snippet, 0, MaxSnippet),
	); err != nil {
		return err
	}
	switch {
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
	case f.StartLine < 1 || f.StartCol < 1 || f.EndLine < f.StartLine || f.EndCol < 1 ||
		f.EndLine > math.MaxInt32 || f.StartCol > math.MaxInt32 || f.EndCol > math.MaxInt32:
		return errors.New("bad location")
	}
	return nil
}

func score(s float64) bool { return s >= 0 && s <= 10 && !math.IsNaN(s) }
