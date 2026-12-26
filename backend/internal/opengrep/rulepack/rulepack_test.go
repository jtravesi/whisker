package rulepack

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

const goodRule = `rules:
  - id: py-test-rule
    languages: [python]
    severity: ERROR
    message: Do not do this.
    metadata:
      title: Test rule
      cwe: [CWE-89]
      owasp: "A05:2025"
      vuln_class: sqli
      sink_type: sql-query
      verifier: sqlmap
      confidence: medium
      cvss_v3_1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
      cvss_v4_0: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    pattern: execute(...)
`

func build(t *testing.T, files map[string]string) ([]Rule, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return Build(fsys, taxonomy.OWASP2025())
}

// Rules that follow values have a folder and options of their own.
func TestFlowRules(t *testing.T) {
	const options = "    options:\n      taint_intrafile: true\n      interfile: true\n      taint_assume_safe_functions: true\n"
	flow := strings.Replace(goodRule, "    pattern:", "    mode: taint\n"+options+"    pattern:", 1)
	for name, c := range map[string]struct {
		dir, rule, want string
	}{
		"good":                 {"express", flow, ""},
		"in another folder":    {"generic", flow, "go in express/"},
		"another rule in it":   {"express", goodRule, "go in express/"},
		"without the options":  {"express", strings.Replace(flow, options, "", 1), "taint_intrafile"},
		"an option turned off": {"express", strings.Replace(flow, "interfile: true", "interfile: false", 1), "option interfile"},
		"options without mode": {"generic", strings.Replace(flow, "    mode: taint\n", "", 1), "only with it"},
		"another mode":         {"generic", strings.Replace(goodRule, "    pattern:", "    mode: join\n    pattern:", 1), "mode must be taint"},
	} {
		t.Run(name, func(t *testing.T) {
			rules, err := build(t, map[string]string{c.dir + "/py-test-rule.yaml": c.rule, c.dir + "/py-test-rule.py": "x"})
			if c.want == "" {
				if err != nil || !rules[0].Flow {
					t.Fatalf("%+v, %v", rules, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestBuildGoodRule(t *testing.T) {
	rules, err := build(t, map[string]string{
		"generic/py-test-rule.yaml": goodRule,
		"generic/py-test-rule.py":   "execute(x)\n",
		"README.md":                 "docs",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 {
		t.Fatalf("got %d rules", len(rules))
	}
	r := rules[0]
	if r.ID != "py-test-rule" || r.Title != "Test rule" || r.Description != "Do not do this." || r.OWASP != "A05:2025" ||
		len(r.CWE) != 1 || r.CWE[0] != 89 || r.File != "generic/py-test-rule.yaml" {
		t.Fatalf("unexpected rule %+v", r)
	}
	if r.CVSS31.Score != 9.8 || r.CVSS40.Score != 9.3 {
		t.Fatalf("scores %v %v", r.CVSS31.Score, r.CVSS40.Score)
	}
}

func TestBuildRejects(t *testing.T) {
	cases := []struct {
		name, find, replace, want string
	}{
		{"bad cwe", "[CWE-89]", "[89]", "bad CWE"},
		{"cwe outside view 1450", "[CWE-89]", "[CWE-1333]", "not in CWE view 1450"},
		{"owasp mismatch", `owasp: "A05:2025"`, `owasp: "A01:2025"`, "maps to A05:2025"},
		{"unknown owasp", `owasp: "A05:2025"`, `owasp: "A05:2021"`, "not an OWASP Top 10:2025 category"},
		{"bad cvss 3.1", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L", "cvss_v3_1"},
		{"cvss 3.0 header", "CVSS:3.1/", "CVSS:3.0/", "cvss_v3_1"},
		{"bad cvss 4.0", "VC:H/VI:H", "VC:Q/VI:H", "cvss_v4_0"},
		{"missing cvss 4.0", `      cvss_v4_0: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"` + "\n", "", "cvss_v4_0"},
		{"bad confidence", "confidence: medium", "confidence: certain", "confidence"},
		{"missing title", "      title: Test rule\n", "", "title is required"},
		{"bad vuln class", "vuln_class: sqli", "vuln_class: SQLi", "vuln_class"},
		{"unknown metadata", "      confidence: medium\n", "      confidence: medium\n      owner: someone\n", "metadata"},
		{"bad id", "id: py-test-rule", "id: Py_Rule", "id must match"},
		{"bad severity", "severity: ERROR", "severity: HIGH", "severity"},
		{"interpolated message", "message: Do not do this.", "message: Do not pass $X here.", "interpolate"},
		{"no languages", "languages: [python]", "languages: []", "languages are required"},
		{"metavariable-pattern", "    pattern: execute(...)\n", "    patterns:\n      - pattern: execute($X)\n      - metavariable-pattern:\n          metavariable: $X\n          pattern: a\n", "metavariable-pattern"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := strings.Replace(goodRule, c.find, c.replace, 1)
			if body == goodRule {
				t.Fatalf("fixture did not change")
			}
			_, err := build(t, map[string]string{
				"generic/py-test-rule.yaml": body,
				"generic/py-test-rule.py":   "execute(x)\n",
			})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
		})
	}
}

func TestBuildRequiresTestFile(t *testing.T) {
	_, err := build(t, map[string]string{"generic/py-test-rule.yaml": goodRule})
	if err == nil || !strings.Contains(err.Error(), "no test file") {
		t.Fatalf("got %v", err)
	}
}

func TestBuildRejectsDuplicateIDs(t *testing.T) {
	_, err := build(t, map[string]string{
		"generic/py-test-rule.yaml": goodRule,
		"generic/py-test-rule.py":   "x\n",
		"other/py-test-rule.yml":    goodRule,
		"other/py-test-rule.py":     "x\n",
	})
	if err == nil || !strings.Contains(err.Error(), "also in") {
		t.Fatalf("got %v", err)
	}
}

func TestBuildRejectsDuplicateKeys(t *testing.T) {
	_, err := build(t, map[string]string{
		"generic/py-test-rule.yaml": strings.Replace(goodRule, "      title: Test rule\n", "      title: Test rule\n      title: Again\n", 1),
		"generic/py-test-rule.py":   "x\n",
	})
	if err == nil {
		t.Fatal("duplicate metadata key accepted")
	}
}

func TestBuildEmpty(t *testing.T) {
	if _, err := build(t, map[string]string{"README.md": "x"}); err == nil {
		t.Fatal("no rules accepted")
	}
}

// The project's own packs pass every check.
func TestProjectRules(t *testing.T) {
	rules, err := Build(os.DirFS("../../../../rules"), taxonomy.OWASP2025())
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 20 {
		t.Fatalf("only %d rules", len(rules))
	}
}
