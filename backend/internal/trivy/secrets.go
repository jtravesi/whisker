package trivy

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scoring"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

//go:generate cp ../../../taxonomy/trivy-secrets.json secrets.gen.json

// secretsData maps Trivy's built-in secret rules to a CWE, a confidence and
// CVSS vectors. The image build fails if a built-in rule is missing.
//
//go:embed secrets.gen.json
var secretsData []byte

type secretRule struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	CWE        int    `json:"cwe"`
	Confidence string `json:"confidence"`
	Impact     string `json:"impact"`

	owasp    string
	v31, v40 scoring.Score
}

func loadSecretRules() (map[string]secretRule, error) { return parseSecretRules(secretsData) }

func parseSecretRules(data []byte) (map[string]secretRule, error) {
	var doc struct {
		Source  string `json:"source"`
		Impacts map[string]struct {
			CVSS31 string `json:"cvss_v3_1"`
			CVSS40 string `json:"cvss_v4_0"`
		} `json:"impacts"`
		Rules []secretRule `json:"rules"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("secret rules: %w", err)
	}
	out := make(map[string]secretRule, len(doc.Rules))
	for _, r := range doc.Rules {
		_, dup := out[r.ID]
		impact, known := doc.Impacts[r.Impact]
		owasp, mapped := taxonomy.OWASP2025().CategoryOf(r.CWE)
		if r.ID == "" || r.Type == "" || dup || !known || !mapped || !slices.Contains([]string{"high", "medium", "low"}, r.Confidence) {
			return nil, fmt.Errorf("secret rules: bad or repeated rule %q", r.ID)
		}
		r.owasp = owasp
		var err31, err40 error
		r.v31, err31 = scoring.V31(impact.CVSS31)
		r.v40, err40 = scoring.V40(impact.CVSS40)
		if err := errors.Join(err31, err40); err != nil {
			return nil, fmt.Errorf("secret rules: impact %s: %w", r.Impact, err)
		}
		out[r.ID] = r
	}
	if len(out) == 0 {
		return nil, errors.New("secret rules: none")
	}
	return out, nil
}

type secretsTool struct {
	cfg    Config
	rules  map[string]secretRule
	logger *slog.Logger
}

func (t *secretsTool) Name() string           { return Secrets }
func (t *secretsTool) Timeout() time.Duration { return t.cfg.Timeout }

func (t *secretsTool) Spec(job scans.ToolJob) (jobs.Spec, error) {
	s := t.cfg.spec(job, "secret", "--secret-config="+secretConfig, "--cache-dir=/tmp/cache")
	// Trivy's log could quote what it scans (SEC-41).
	s.DiscardStderr = true
	return s, nil
}

// secretsOutput is the part of the output the adapter reads. Trivy also
// gives the matched line and the code around it, masking only the secrets
// it recognises: another one on the same line stays in clear. They are left
// out here, so they are never decoded, stored or logged (SEC-42).
type secretsOutput struct {
	Results []struct {
		Target  string
		Class   string
		Secrets []struct {
			RuleID    string
			StartLine int64
			EndLine   int64
		}
	}
}

// Parse implements scans.Tool. Its errors and logs never quote the output.
func (t *secretsTool) Parse(ctx context.Context, job scans.ToolJob, res jobs.Result) (scans.Outcome, error) {
	if err := checkOutput(res); err != nil {
		return scans.Outcome{}, err
	}
	var out secretsOutput
	if json.Unmarshal(res.Stdout, &out) != nil {
		return scans.Outcome{}, errors.New("decode trivy output: invalid JSON")
	}
	type key struct {
		rule, file string
		start, end int64
	}
	seen := map[key]bool{}
	dropped := map[string]int{}
	findings := []scans.Finding{}
	for _, r := range out.Results {
		if r.Class != "secret" {
			continue
		}
		file, inside := codePath(r.Target)
		for _, s := range r.Secrets {
			rule, ok := t.rules[s.RuleID]
			switch {
			case !ok:
				dropped["unknown rule"]++
				continue
			case !inside:
				dropped["path outside the code root"]++
				continue
			case s.StartLine < 1 || s.EndLine < s.StartLine || s.EndLine > math.MaxInt32:
				dropped["bad position"]++
				continue
			}
			k := key{rule.ID, file, s.StartLine, s.EndLine}
			if seen[k] {
				continue
			}
			seen[k] = true
			if len(findings) == scans.MaxFindings {
				return scans.Outcome{}, fmt.Errorf("%w: over %d findings", scans.ErrOutputTooLarge, scans.MaxFindings)
			}
			findings = append(findings, scans.Finding{
				Category: scans.CategorySecrets, ToolVersion: Version, RuleID: rule.ID,
				Title: "Hard-coded secret: " + rule.Type, Description: secretDescription(rule),
				CWE: []int{rule.CWE}, OWASP: rule.owasp, Confidence: rule.Confidence,
				CVSS31Vector: rule.v31.Vector, CVSS31Score: rule.v31.Score,
				CVSS40Vector: rule.v40.Vector, CVSS40Score: rule.v40.Score,
				File: file, StartLine: int(s.StartLine), EndLine: int(s.EndLine), SecretType: rule.Type,
			})
		}
	}
	for reason, n := range dropped {
		t.logger.WarnContext(ctx, "trivy secrets dropped", "scan_id", job.ScanID, "job_id", job.ID, "reason", reason, "count", n)
	}
	return scans.Outcome{Findings: findings}, nil
}

func secretDescription(r secretRule) string {
	if r.Impact == "low" {
		return "The code contains a value that identifies an application or account (" + r.Type + "). It gives no access on its own, " +
			"but it helps an attacker who also gets the secret that goes with it. Check that the matching secret is not in the code either."
	}
	return "The code contains a credential (" + r.Type + "). Anyone who can read the code, its history or a build of it can use it. " +
		"Revoke it at its provider and issue a new one: removing it from the code is not enough. " +
		"Load the new one at run time, from an environment variable or a secrets manager."
}
