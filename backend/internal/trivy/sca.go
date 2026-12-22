package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scoring"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

// vulnerableComponent is CWE-1395, dependency on a vulnerable third-party
// component. Its OWASP category is that of every dependency finding: the
// weakness to fix is the dependency.
const vulnerableComponent = 1395

var (
	vulnID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	ecosystem = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// cvssSources in order of preference.
	cvssSources = []string{"nvd", "ghsa", "redhat"}
)

type scaTool struct {
	cfg    Config
	logger *slog.Logger
}

func (t *scaTool) Name() string           { return SCA }
func (t *scaTool) Timeout() time.Duration { return t.cfg.Timeout }

// Spec mounts the current database, which never changes under the job.
func (t *scaTool) Spec(job scans.ToolJob) (jobs.Spec, error) {
	db, err := t.cfg.Database()
	if err != nil {
		return jobs.Spec{}, fmt.Errorf("%w: %w", scans.ErrNotReady, err)
	}
	s := t.cfg.spec(job, "vuln",
		"--pkg-types=library", "--list-all-pkgs=false", "--include-dev-deps", "--offline-scan",
		"--skip-db-update", "--skip-java-db-update", "--skip-vex-repo-update",
		"--cache-dir="+dbPath)
	s.Mounts = append(s.Mounts, jobs.Mount{Volume: t.cfg.DBVolume, Subpath: db.Name, Target: dbPath, ReadOnly: true})
	return s, nil
}

// databaseDate is when the database the job used was published.
func databaseDate(spec jobs.Spec) *time.Time {
	for _, m := range spec.Mounts {
		if at, ok := docker.TrivyDBTime(m.Subpath); ok && m.Target == dbPath {
			return &at
		}
	}
	return nil
}

type scaOutput struct {
	Results []struct {
		Target          string
		Class           string
		Type            string
		Vulnerabilities []vulnerability
	}
}

type vulnerability struct {
	VulnerabilityID  string
	PkgName          string
	InstalledVersion string
	FixedVersion     string
	Title            string
	Description      string
	Severity         string
	CweIDs           []string
	CVSS             map[string]struct{ V3Vector, V40Vector string }
}

// Parse implements scans.Tool. Results it cannot normalise are dropped and
// counted in the log.
func (t *scaTool) Parse(ctx context.Context, job scans.ToolJob, res jobs.Result) (scans.Outcome, error) {
	if err := checkOutput(res); err != nil {
		return scans.Outcome{}, err
	}
	var out scaOutput
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return scans.Outcome{}, fmt.Errorf("decode trivy output: %w", err)
	}
	type key struct{ id, pkg, version, file string }
	seen := map[key]bool{}
	manifests := map[string]bool{}
	dropped := map[string]int{}
	findings := []scans.Finding{}
	for _, r := range out.Results {
		if r.Class != "lang-pkgs" {
			continue
		}
		file, ok := codePath(r.Target)
		if !ok || !ecosystem.MatchString(r.Type) {
			dropped["bad manifest path or type"] += len(r.Vulnerabilities)
			continue
		}
		manifests[file] = true
		for _, v := range r.Vulnerabilities {
			k := key{v.VulnerabilityID, v.PkgName, v.InstalledVersion, file}
			if seen[k] {
				continue
			}
			seen[k] = true
			f, err := finding(file, r.Type, v)
			if err != nil {
				dropped[err.Error()]++
				continue
			}
			if findings = append(findings, f); len(findings) > scans.MaxFindings {
				return scans.Outcome{}, fmt.Errorf("%w: over %d findings", scans.ErrOutputTooLarge, scans.MaxFindings)
			}
		}
	}
	for reason, n := range dropped {
		t.logger.WarnContext(ctx, "trivy vulnerabilities dropped", "scan_id", job.ScanID, "job_id", job.ID, "reason", reason, "count", n)
	}
	return scans.Outcome{Findings: findings, Manifests: new(len(manifests)), DatabaseUpdatedAt: databaseDate(res.Spec)}, nil
}

var (
	errBadID      = errors.New("bad vulnerability ID")
	errBadPackage = errors.New("bad package or version")
	errNoScore    = errors.New("no score")
)

// finding normalises one vulnerability. Its title and description are the
// advisory's, as plain text.
func finding(file, eco string, v vulnerability) (scans.Finding, error) {
	if !vulnID.MatchString(v.VulnerabilityID) {
		return scans.Finding{}, errBadID
	}
	if !name(v.PkgName, scans.MaxPackage) || !name(v.InstalledVersion, scans.MaxVersion) {
		return scans.Finding{}, errBadPackage
	}
	var v31, v40 []string
	for _, src := range cvssSources {
		v31 = append(v31, v.CVSS[src].V3Vector)
		v40 = append(v40, v.CVSS[src].V40Vector)
	}
	score, err := scoring.Published(v31, v40, v.Severity)
	if err != nil {
		return scans.Finding{}, errNoScore
	}
	title := plain(strings.Join(strings.Fields(v.Title), " "), scans.MaxTitle)
	if title == "" {
		title = plain(v.VulnerabilityID+" in "+v.PkgName, scans.MaxTitle)
	}
	owasp, _ := taxonomy.OWASP2025().CategoryOf(vulnerableComponent)
	return scans.Finding{
		Category: scans.CategorySCA, ToolVersion: Version, RuleID: v.VulnerabilityID,
		Title: title, Description: plain(v.Description, scans.MaxDescription),
		CWE: cwes(v.CweIDs), OWASP: owasp, Confidence: "high",
		CVSS31Vector: score.V31.Vector, CVSS31Score: score.V31.Score, CVSS31Estimated: score.V31Estimated,
		CVSS40Vector: score.V40.Vector, CVSS40Score: score.V40.Score, CVSS40Estimated: score.V40Estimated,
		File: file,
		Dependency: &scans.Dependency{
			Package: v.PkgName, InstalledVersion: v.InstalledVersion, Ecosystem: eco,
			FixedVersion: plain(v.FixedVersion, scans.MaxFixed),
		},
	}, nil
}

// cwes parses the published CWE IDs, or returns CWE-1395 when there are
// none.
func cwes(ids []string) []int {
	var out []int
	for _, id := range ids {
		if n, ok := taxonomy.ParseCWE(id); ok && !slices.Contains(out, n) && len(out) < scans.MaxCWEs {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return []int{vulnerableComponent}
	}
	return out
}

func hidden(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }

// name reports whether s, a package name or version, can be shown as it is.
func name(s string, limit int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit && !strings.ContainsFunc(s, hidden)
}

// plain cleans text from an advisory and caps it to limit characters. It
// stays plain text: the UI escapes it (SEC-16).
func plain(s string, limit int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if hidden(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit-1]) + "…"
	}
	return s
}
