package trivy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/trivydb"
)

const dbName = "db-1797966822"

func newTools(t *testing.T, database func() (trivydb.Version, error)) (Tools, *bytes.Buffer) {
	t.Helper()
	if database == nil {
		database = func() (trivydb.Version, error) { return trivydb.Version{Name: dbName}, nil }
	}
	var log bytes.Buffer
	ts, err := New(Config{
		Image: "whisker-trivy:local", Timeout: 15 * time.Minute, MemoryBytes: 2 << 30, NanoCPUs: 2e9, MaxOutputBytes: 32 << 20,
		DBVolume: "whisker_trivy-db", Database: database,
	}, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return ts, &log
}

func job() scans.ToolJob {
	return scans.ToolJob{ID: uuid.New(), ScanID: uuid.New(), CodeVolume: docker.CodeVolumeName(uuid.New())}
}

func result(stdout string) jobs.Result {
	return jobs.Result{Output: docker.Output{Stdout: []byte(stdout)}}
}

func parse(t *testing.T, tool scans.Tool, res jobs.Result) scans.Outcome {
	t.Helper()
	out, err := tool.Parse(t.Context(), job(), res)
	if err != nil {
		t.Fatal(err)
	}
	if err := scans.CheckOutcome(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVersionMatchesDockerfile(t *testing.T) {
	b, err := os.ReadFile("../../../tools/trivy/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(?m)^ARG TRIVY_VERSION=(\S+)$`).FindSubmatch(b); m == nil || string(m[1]) != Version {
		t.Fatalf("Dockerfile has TRIVY_VERSION %q, the adapter %q", m, Version)
	}
}

func TestSpecs(t *testing.T) {
	ts, _ := newTools(t, nil)
	policy := dockerproxy.Policy{
		Images: []string{"whisker-trivy:local"}, UploadsVolume: "whisker_uploads", TrivyDBVolume: "whisker_trivy-db",
		MaxMemory: 8 << 30, MaxNanoCPUs: 4e9, MaxPids: 1024, MaxLogBytes: 512 << 20,
	}
	for _, tool := range []scans.Tool{ts.SCA, ts.Secrets} {
		s, err := tool.Spec(job())
		if err != nil {
			t.Fatal(err)
		}
		if err := policy.CheckCreate(jobs.ContainerSpec("whisker_uploads", s)); err != nil {
			t.Errorf("%s: the proxy refuses it: %v", tool.Name(), err)
		}
		for _, want := range []string{"--config=", "--ignorefile=", "--skip-version-check", "--disable-telemetry", "--timeout=16m0s", "--skip-dirs=**/node_modules"} {
			if !slices.Contains(s.Cmd, want) {
				t.Errorf("%s: no %s in %v", tool.Name(), want, s.Cmd)
			}
		}
		if s.Cmd[len(s.Cmd)-1] != "/scan" || s.Mounts[0].Target != "/scan/src" || s.TmpfsBytes == 0 {
			t.Errorf("%s: %+v", tool.Name(), s)
		}
	}
	sca, _ := ts.SCA.Spec(job())
	if m := sca.Mounts[1]; m.Subpath != dbName || !m.ReadOnly || !slices.Contains(sca.Cmd, "--skip-db-update") || !slices.Contains(sca.Cmd, "--offline-scan") {
		t.Errorf("sca: %+v", sca)
	}
	secrets, _ := ts.Secrets.Spec(job())
	if len(secrets.Mounts) != 1 || !secrets.DiscardStderr || !slices.Contains(secrets.Cmd, "--secret-config=/etc/trivy/secret.yaml") {
		t.Errorf("secrets: %+v", secrets)
	}
}

func TestSCAWaitsForDatabase(t *testing.T) {
	ts, _ := newTools(t, func() (trivydb.Version, error) { return trivydb.Version{}, trivydb.ErrNone })
	if _, err := ts.SCA.Spec(job()); !errors.Is(err, scans.ErrNotReady) {
		t.Fatalf("got %v", err)
	}
	if _, err := ts.Secrets.Spec(job()); err != nil {
		t.Fatalf("secrets need no database: %v", err)
	}
}

// Real output of the pinned Trivy, without its reference lists.
func TestSCARealOutput(t *testing.T) {
	ts, log := newTools(t, nil)
	res := result(fixture(t, "sca.json"))
	res.Spec, _ = ts.SCA.Spec(job())
	out := parse(t, ts.SCA, res)
	if len(out.Findings) != 12 || *out.Manifests != 2 || out.Files != nil || log.Len() != 0 {
		t.Fatalf("%d findings in %d manifests, log %s", len(out.Findings), *out.Manifests, log)
	}
	if out.DatabaseUpdatedAt == nil || out.DatabaseUpdatedAt.Unix() != 1797966822 {
		t.Fatalf("database date %v", out.DatabaseUpdatedAt)
	}
	byID := map[string]scans.Finding{}
	for _, f := range out.Findings {
		byID[f.RuleID] = f
		if f.OWASP != "A03:2025" || f.Confidence != "high" || f.Category != scans.CategorySCA {
			t.Errorf("%s: %+v", f.RuleID, f)
		}
	}
	f := byID["CVE-2020-8203"]
	if !slices.Equal(f.CWE, []int{770, 1321}) || f.CVSS31Score != 7.4 || f.CVSS31Estimated || !f.CVSS40Estimated ||
		f.File != "apps/shop/package-lock.json" || *f.Dependency != (scans.Dependency{Package: "lodash", InstalledVersion: "4.17.15", FixedVersion: "4.17.19", Ecosystem: "npm"}) ||
		f.Title != "nodejs-lodash: prototype pollution in zipObjectDeep function" {
		t.Errorf("got %+v %+v", f, f.Dependency)
	}
	// GitHub publishes a 4.0 vector for this one, NVD only 3.1.
	if f := byID["CVE-2025-13465"]; f.CVSS31Estimated || f.CVSS40Estimated {
		t.Errorf("got %+v", f)
	}
	// An advisory without CVE, CWE or vectors.
	if f := byID["NSWG-ECO-516"]; !slices.Equal(f.CWE, []int{1395}) || !f.CVSS31Estimated || !f.CVSS40Estimated {
		t.Errorf("got %+v", f)
	}
}

const start = "{\n  \"SchemaVersion\": 2,\n"

func vuln(fields string) string {
	return start + `"Results":[{"Target":"src/go.mod","Class":"lang-pkgs","Type":"gomod","Vulnerabilities":[{
		"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1","Severity":"LOW"` + fields + `}]}]}`
}

func TestSCAHostileOutput(t *testing.T) {
	ts, _ := newTools(t, nil)
	for name, tc := range map[string]struct {
		out  string
		want int
	}{
		"plain":            {vuln(""), 1},
		"bad ID":           {vuln(`,"VulnerabilityID":"<img src=x>"`), 0},
		"no package":       {vuln(`,"PkgName":""`), 0},
		"control in name":  {vuln(`,"PkgName":"a\u001b[31m"`), 0},
		"long version":     {vuln(`,"InstalledVersion":"` + strings.Repeat("1", 200) + `"`), 0},
		"bad vectors":      {vuln(`,"CVSS":{"nvd":{"V3Vector":"nonsense","V40Vector":"CVSS:4.0/x"}}`), 1},
		"long text":        {vuln(`,"Title":"` + strings.Repeat("é", 900) + `","Description":"` + strings.Repeat("é\\u0000\\u202e", 9000) + `","FixedVersion":"` + strings.Repeat("1, ", 900) + `"`), 1},
		"many CWEs":        {vuln(`,"CweIDs":["CWE-1","CWE-1","x"` + strings.Repeat(`,"CWE-2","CWE-3"`, 50) + `]`), 1},
		"escaping path":    {strings.Replace(vuln(""), `"src/go.mod"`, `"src/../go.mod"`, 1), 0},
		"outside the code": {strings.Replace(vuln(""), `"src/go.mod"`, `"go.mod"`, 1), 0},
		"absolute path":    {strings.Replace(vuln(""), `"src/go.mod"`, `"/etc/go.mod"`, 1), 0},
		"bad type":         {strings.Replace(vuln(""), `"gomod"`, `"<b>"`, 1), 0},
		"system packages":  {strings.Replace(vuln(""), `"lang-pkgs"`, `"os-pkgs"`, 1), 0},
		"no results":       {start + `"ArtifactName":"/src"}`, 0},
	} {
		if out := parse(t, ts.SCA, result(tc.out)); len(out.Findings) != tc.want {
			t.Errorf("%s: %d findings", name, len(out.Findings))
		}
	}
	// The same vulnerability twice is one finding.
	one := vuln("")
	i := strings.Index(one, `[{
		"Vuln`)
	entry := one[i+1 : len(one)-len("]}]}")]
	if out := parse(t, ts.SCA, result(strings.Replace(one, entry, entry+","+entry, 1))); len(out.Findings) != 1 {
		t.Errorf("repeated: %d findings", len(out.Findings))
	}
}

func TestBadOutput(t *testing.T) {
	ts, _ := newTools(t, nil)
	for _, tool := range []scans.Tool{ts.SCA, ts.Secrets} {
		for name, res := range map[string]jobs.Result{
			"exit code": {ExitCode: 1, Output: docker.Output{Stdout: []byte(start + "}")}},
			"empty":     {},
			"cut short": result(start + `"Results":[`),
			"bad type":  result(start + `"Results":"hunter2"}`),
		} {
			_, err := tool.Parse(t.Context(), job(), res)
			if err == nil || errors.Is(err, scans.ErrOutputTooLarge) || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s, %s: %v", tool.Name(), name, err)
			}
		}
		if _, err := tool.Parse(t.Context(), job(), result(`"Results":[]}`)); !errors.Is(err, scans.ErrOutputTooLarge) {
			t.Errorf("%s: lost start: %v", tool.Name(), err)
		}
	}
	var b strings.Builder
	for i := range scans.MaxFindings + 1 {
		fmt.Fprintf(&b, `,{"RuleID":"private-key","StartLine":%d,"EndLine":%d}`, i+1, i+1)
	}
	if _, err := ts.Secrets.Parse(t.Context(), job(), result(secret(b.String()[1:]))); !errors.Is(err, scans.ErrOutputTooLarge) {
		t.Errorf("too many findings: %v", err)
	}
}

// Real output of the pinned Trivy on fake secrets. One line also holds a
// password Trivy does not recognise, which its output shows in clear.
func TestSecretsRealOutput(t *testing.T) {
	ts, log := newTools(t, nil)
	raw := fixture(t, "secrets.json")
	if !strings.Contains(raw, "hunter2") {
		t.Fatal("the fixture no longer shows the problem")
	}
	out := parse(t, ts.Secrets, result(raw))
	var got []string
	for _, f := range out.Findings {
		got = append(got, fmt.Sprintf("%s:%d %s CWE-%d %s", f.File, f.StartLine, f.RuleID, f.CWE[0], f.OWASP))
	}
	want := []string{
		"config/aws.js:2 aws-access-key-id CWE-798 A07:2025",
		"config/two.js:1 aws-access-key-id CWE-798 A07:2025",
		"config/two.js:1 github-pat CWE-798 A07:2025",
		"id_rsa.txt:2 private-key CWE-321 A04:2025",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	stored, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	// Not even the masked line is kept.
	if strings.Contains(string(stored)+log.String(), "hunter2") || strings.Contains(string(stored), "***") {
		t.Fatalf("part of the line was kept: %s", stored)
	}
	if out.Files != nil || out.Manifests != nil || out.DatabaseUpdatedAt != nil {
		t.Fatalf("got %+v", out)
	}
}

func secret(entries string) string {
	return start + `"Results":[{"Target":"src/a.js","Class":"secret","Secrets":[` + entries + `]}]}`
}

func TestSecretsHostileOutput(t *testing.T) {
	ts, log := newTools(t, nil)
	const ok = `{"RuleID":"private-key","StartLine":1,"EndLine":2}`
	for name, tc := range map[string]struct {
		out  string
		want int
	}{
		"plain":         {secret(ok), 1},
		"repeated":      {secret(ok + "," + ok), 1},
		"unknown rule":  {secret(`{"RuleID":"hunter2","StartLine":1,"EndLine":1}`), 0},
		"line 0":        {secret(`{"RuleID":"private-key","StartLine":0,"EndLine":1}`), 0},
		"end first":     {secret(`{"RuleID":"private-key","StartLine":3,"EndLine":1}`), 0},
		"huge line":     {secret(`{"RuleID":"private-key","StartLine":1,"EndLine":9999999999}`), 0},
		"escaping path": {strings.Replace(secret(ok), "a.js", "a/../../b", 1), 0},
	} {
		if out := parse(t, ts.Secrets, result(tc.out)); len(out.Findings) != tc.want {
			t.Errorf("%s: %d findings", name, len(out.Findings))
		}
	}
	if !strings.Contains(log.String(), "unknown rule") || strings.Contains(log.String(), "hunter2") {
		t.Errorf("log: %s", log)
	}
}

func TestSecretRules(t *testing.T) {
	rules, err := loadSecretRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 100 {
		t.Fatalf("%d rules", len(rules))
	}
	for name, doc := range map[string]string{
		"unknown impact":   `{"source":"s","impacts":{},"rules":[{"id":"a","type":"A","cwe":798,"confidence":"high","impact":"x"}]}`,
		"unmapped CWE":     `{"source":"s","impacts":{"x":{}},"rules":[{"id":"a","type":"A","cwe":999999,"confidence":"high","impact":"x"}]}`,
		"bad vector":       `{"source":"s","impacts":{"x":{"cvss_v3_1":"no"}},"rules":[{"id":"a","type":"A","cwe":798,"confidence":"high","impact":"x"}]}`,
		"unknown field":    `{"source":"s","rulez":[]}`,
		"no rules":         `{"source":"s"}`,
		"wrong confidence": `{"source":"s","impacts":{"x":{}},"rules":[{"id":"a","type":"A","cwe":798,"confidence":"sure","impact":"x"}]}`,
	} {
		if _, err := parseSecretRules([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
