package opengrep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

var testCfg = Config{
	Image: "whisker-opengrep:local", Timeout: 30 * time.Minute, MemoryBytes: 2 << 30, NanoCPUs: 2e9,
	MaxOutputBytes: 32 << 20, FileTimeout: 30 * time.Second, MaxFileBytes: 1 << 20,
}

func newTestTool(t *testing.T) *Tool {
	t.Helper()
	tool, err := New(testCfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return tool
}

func testJob() scans.ToolJob {
	upload := uuid.New()
	return scans.ToolJob{ID: uuid.New(), ScanID: uuid.New(), ProjectID: uuid.New(), UploadID: upload, Tool: Name, CodeVolume: docker.CodeVolumeName(upload)}
}

func jobResult(stdout string) jobs.Result {
	return jobs.Result{Output: docker.Output{Stdout: []byte(stdout)}}
}

func TestEmbeddedRules(t *testing.T) {
	rules, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 20 {
		t.Fatalf("%d rules", len(rules))
	}
	for id, r := range rules {
		if r.ID != id || r.Title == "" || len(r.CWE) == 0 || r.OWASP == "" || r.CVSS31.Vector == "" || r.CVSS40.Vector == "" {
			t.Errorf("incomplete rule %s: %+v", id, r)
		}
	}
}

// The adapter reports the version the image is built with.
func TestVersionMatchesDockerfile(t *testing.T) {
	b, err := os.ReadFile("../../../tools/opengrep/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ARG OPENGREP_VERSION=(\S+)$`).FindSubmatch(b)
	if m == nil || string(m[1]) != Version {
		t.Fatalf("Dockerfile has OPENGREP_VERSION %q, the adapter %q", m, Version)
	}
}

func TestNewNeedsLimits(t *testing.T) {
	bad := testCfg
	bad.MaxOutputBytes = 0
	if _, err := New(bad, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("missing output cap accepted")
	}
}

// At the largest OPENGREP_MAX_OUTPUT_MB (64), the job's log stays within
// the proxy's default DOCKER_PROXY_MAX_LOG_MB (512).
func TestLogMaxBytesWithinProxyDefault(t *testing.T) {
	if n := LogMaxBytes(64 << 20); n > 512<<20 {
		t.Fatalf("log of %d MiB over the proxy default", n>>20)
	}
}

func TestSpec(t *testing.T) {
	tool := newTestTool(t)
	job := testJob()
	spec, err := tool.Spec(job)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Image != testCfg.Image || spec.Limits.Timeout != testCfg.Timeout || spec.Limits.MemoryBytes != testCfg.MemoryBytes ||
		spec.Limits.NanoCPUs != testCfg.NanoCPUs || spec.MaxStdout != testCfg.MaxOutputBytes {
		t.Fatalf("limits: %+v", spec)
	}
	// Docker may store each output byte as six (`<` as \u003c).
	if spec.LogMaxBytes < 6*int64(spec.MaxStdout)+16<<20 {
		t.Fatalf("log file %d too small for output cap %d", spec.LogMaxBytes, spec.MaxStdout)
	}
	if len(spec.Mounts) != 1 || spec.Mounts[0].Volume != job.CodeVolume || spec.Mounts[0].Target != scans.CodePath || !spec.Mounts[0].ReadOnly {
		t.Fatalf("mounts: %+v", spec.Mounts)
	}
	if !slices.Equal(spec.Entrypoint, []string{"/usr/local/bin/opengrepscan"}) ||
		!slices.Equal(spec.Cmd[:13], []string{"-root", "/src", "-timeout", "30m0s", "-max-output", "33554432", "-max-kept", "67108864", "-flow-rules", "/rules/express", "-flow-memory", "1536", "--"}) {
		t.Fatalf("command: %v %v", spec.Entrypoint, spec.Cmd)
	}
	args := strings.Join(spec.Cmd, " ")
	for _, want := range []string{
		"scan --json --verbose", "--config /rules/generic ", "--no-rewrite-rule-ids", "--project-root /src",
		"--x-ignore-semgrepignore-files", "--disable-nosem", "--timeout 30 ", "--max-target-bytes 1048576",
		"--max-memory 768", "--jobs 2", "--exclude node_modules",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("command lacks %q: %s", want, args)
		}
	}
	if spec.Cmd[len(spec.Cmd)-1] != scans.CodePath {
		t.Errorf("target is not the code root: %v", spec.Cmd)
	}
}

// Real output of the image (testdata/scan.json): a few rule test files, a
// file that does not parse, a file over the size limit, node_modules, an
// uploaded .semgrepignore that must not apply and a nosem comment that
// must not hide the finding.
func TestParseRealOutput(t *testing.T) {
	stdout, err := os.ReadFile("testdata/scan.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(string(stdout)+"\n"+flowsDone))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 14 {
		t.Fatalf("%d findings", len(out.Findings))
	}
	if err := scans.CheckOutcome(out); err != nil {
		t.Fatal(err)
	}
	if f := out.Files; f == nil || f.Scanned != 7 || f.Skipped != 2 || f.Errored != 1 {
		t.Fatalf("files: %+v", out.Files)
	}
	if len(out.Unanalysed) != 3 || slices.ContainsFunc(out.Unanalysed, func(p string) bool { return !scans.CleanPath(p) }) {
		t.Fatalf("unanalysed: %q", out.Unanalysed)
	}
	var sqli, nosem *scans.Finding
	for i, f := range out.Findings {
		if f.File == "app/js-sqli-string-building.js" && sqli == nil {
			sqli = &out.Findings[i]
		}
		if f.File == "lib/nosem.py" {
			nosem = &out.Findings[i]
		}
	}
	if nosem == nil {
		t.Error("a nosem comment hid a finding")
	}
	if sqli == nil {
		t.Fatal("no finding in the file ignored by the uploaded .semgrepignore")
	}
	if sqli.RuleID != "js-sqli-string-building" || sqli.ToolVersion != Version || sqli.Title != "SQL Injection" ||
		!slices.Equal(sqli.CWE, []int{89}) || sqli.OWASP != "A05:2025" || sqli.Confidence != "medium" ||
		sqli.CVSS31Score != 9.8 || sqli.CVSS40Score != 9.3 || sqli.StartLine != 3 || sqli.StartCol < 1 ||
		!strings.Contains(sqli.Snippet, "db.query(") {
		t.Fatalf("sqli finding: %+v", *sqli)
	}
}

func fakeOutput(results ...string) string {
	return `{"version":"2.2.0","results":[` + strings.Join(results, ",") + `],"errors":[],"paths":{"scanned":["/src/a.py"]}}`
}

func res(checkID, path string, startLine, startCol, endLine, endCol int, lines string) string {
	q := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	return fmt.Sprintf(`{"check_id":%s,"path":%s,"start":{"line":%d,"col":%d},"end":{"line":%d,"col":%d},"extra":{"lines":%s,"message":"ignored","metadata":{"cwe":["CWE-1"]}}}`,
		q(checkID), q(path), startLine, startCol, endLine, endCol, q(lines))
}

func TestParseDropsBadResults(t *testing.T) {
	good := res("py-code-injection-eval", "/src/app/a.py", 3, 1, 3, 8, "eval(x)")
	cases := map[string]string{
		"unknown rule":      res("not-a-rule", "/src/app/a.py", 1, 1, 1, 2, "x"),
		"absolute path":     res("py-code-injection-eval", "/etc/passwd", 1, 1, 1, 2, "x"),
		"outside code root": res("py-code-injection-eval", "/srcx/a.py", 1, 1, 1, 2, "x"),
		"dot dot":           res("py-code-injection-eval", "/src/../etc/passwd", 1, 1, 1, 2, "x"),
		"inner dot dot":     res("py-code-injection-eval", "/src/a/../../etc/passwd", 1, 1, 1, 2, "x"),
		"unclean":           res("py-code-injection-eval", "/src/a//b.py", 1, 1, 1, 2, "x"),
		"code root":         res("py-code-injection-eval", "/src/", 1, 1, 1, 2, "x"),
		"relative":          res("py-code-injection-eval", "app/a.py", 1, 1, 1, 2, "x"),
		"control character": res("py-code-injection-eval", "/src/a\nb.py", 1, 1, 1, 2, "x"),
		"line 0":            res("py-code-injection-eval", "/src/a.py", 0, 1, 1, 2, "x"),
		"end before start":  res("py-code-injection-eval", "/src/a.py", 5, 1, 4, 2, "x"),
		"column 0":          res("py-code-injection-eval", "/src/a.py", 1, 0, 1, 2, "x"),
		"line over int32":   res("py-code-injection-eval", "/src/a.py", 1, 1, 1<<40, 2, "x"),
		"long path":         res("py-code-injection-eval", "/src/"+strings.Repeat("a", 1025), 1, 1, 1, 2, "x"),
		"nul in rule id":    res("py-code-injection-eval\x00", "/src/a.py", 1, 1, 1, 2, "x"),
		"nul in path":       res("py-code-injection-eval", "/src/a\x00.py", 1, 1, 1, 2, "x"),
		"escape in path":    res("py-code-injection-eval", "/src/a\x1b[31m.py", 1, 1, 1, 2, "x"),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(fakeOutput(good, bad)))
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Findings) != 1 || out.Findings[0].File != "app/a.py" {
				t.Fatalf("findings: %+v", out.Findings)
			}
		})
	}
}

// flowsDone is what the rules that follow values add when they find nothing.
const flowsDone = `{"flows":{"done":true,"first_in_memory":true,"results":[],"failed":[]}}`

func TestParseFlows(t *testing.T) {
	const scanned = `"scanned":["/src/a.js","/src/lib/b.TS","/src/c.py"]`
	parse := func(added string, results ...string) scans.Outcome {
		t.Helper()
		first := strings.Replace(fakeOutput(results...), `"scanned":["/src/a.py"]`, scanned, 1)
		out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(first+added))
		if err != nil {
			t.Fatal(err)
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	one := res("express-sqli", "/src/a.js", 1, 1, 1, 9, "db.query(a)")
	more := `{"flows":{"done":true,"results":[` + res("express-xxe", "/src/lib/b.TS", 2, 1, 2, 9, "parse(x)") + `,` +
		res("not-a-rule", "/src/a.js", 1, 1, 1, 2, "x") + `,` + res("express-xxe", "/etc/passwd", 1, 1, 1, 2, "x") +
		`],"failed":["/src/bad.js","/etc/passwd"]}}`
	out := parse("\n"+more+"\n"+`{"context":[{"r":1,"b":"before\n","a":""}]}`+"\n", one)
	if len(out.Findings) != 2 || out.Findings[1].RuleID != "express-xxe" || out.Findings[1].File != "lib/b.TS" ||
		out.Findings[1].Context == nil || out.Findings[1].Context.Before[0] != "before" {
		t.Fatalf("findings: %+v", out.Findings)
	}
	if out.FlowsIncomplete || !slices.Equal(out.Unanalysed, []string{"bad.js"}) || out.Files.Errored != 1 {
		t.Fatalf("complete: %v %q %+v", out.FlowsIncomplete, out.Unanalysed, out.Files)
	}
	// What they had found when they stopped is kept.
	if out := parse("\n"+strings.Replace(more, `"done":true`, `"done":false`, 1), one); len(out.Findings) != 2 || !out.FlowsIncomplete {
		t.Errorf("stopped: %+v", out)
	}
	for name, added := range map[string]string{
		"no line":     "\n",
		"not done":    "\n" + `{"flows":{"done":false}}`,
		"cut":         "\n" + `{"flows":{"done":true,"results":[`,
		"wrong types": "\n" + `{"flows":{"done":true,"results":{}}}`,
	} {
		out := parse(added, one)
		if len(out.Findings) != 1 || !out.FlowsIncomplete || !slices.Equal(out.Unanalysed, []string{"a.js", "lib/b.TS"}) {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

// The rules that follow values never cost what the others found.
// The path of a value is output of a tool too: a bad one is not kept, and the
// finding is.
func TestParsePathOfTheValue(t *testing.T) {
	step := func(kind, path string, line int, code string) string {
		b, err := json.Marshal(map[string]any{"k": kind, "p": path, "l": line, "c": code})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	source, sink := step("source", "/src/a.js", 1, "req.query.q"), step("sink", "/src/lib/b.js", 4, "run(x)")
	parse := func(params string, steps ...string) *scans.Flow {
		t.Helper()
		r := strings.TrimSuffix(res("express-sqli", "/src/lib/b.js", 4, 1, 4, 9, "run(x)"), "}") +
			`,"flow":{"steps":[` + strings.Join(steps, ",") + `],"params":[` + params + `]}}`
		out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(fakeOutput()+"\n"+`{"flows":{"done":true,"results":[`+r+`]}}`))
		if err != nil || len(out.Findings) != 1 {
			t.Fatalf("%+v, %v", out.Findings, err)
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Fatal(err)
		}
		return out.Findings[0].Flow
	}
	got := parse(`{"n":"q","in":"query"},{"n":"","in":"query"},{"n":"x","in":"moon"},{"n":"a\u0000","in":"body"},{"n":"<b>","in":"header"}`,
		source, step("step", "/src/a.js", 2, "x = `\x00<b>`\nsecret"), sink)
	want := &scans.Flow{
		Steps: []scans.FlowStep{
			{Kind: "source", File: "a.js", Line: 1, Code: "req.query.q"},
			{Kind: "step", File: "a.js", Line: 2, Code: "x = `<b>`"},
			{Kind: "sink", File: "lib/b.js", Line: 4, Code: "run(x)"},
		},
		Params: []scans.FlowParam{{Name: "q", Place: "query"}, {Name: "<b>", Place: "header"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	many := make([]string, 30)
	for i := range many {
		many[i] = fmt.Sprintf(`{"n":"p%d","in":"body"}`, i)
	}
	if got := parse(strings.Join(many, ","), source, sink); got == nil || len(got.Params) != scans.MaxFlowParams {
		t.Fatalf("many parameters: %+v", got)
	}
	middle := step("step", "/src/a.js", 2, "x")
	for name, steps := range map[string][]string{
		"none": nil, "only one": {source}, "no source": {middle, sink}, "no sink": {source, middle}, "backwards": {sink, source},
		"two sources": {source, source, sink}, "unknown kind": {source, step("x", "/src/a.js", 2, "x"), sink},
		"too many":     slices.Concat([]string{source}, slices.Repeat([]string{middle}, scans.MaxFlowSteps+1), []string{sink}),
		"outside":      {source, step("step", "/etc/passwd", 2, "x"), sink},
		"up":           {source, step("step", "/src/../etc/passwd", 2, "x"), sink},
		"control":      {source, step("step", "/src/a\nb.js", 2, "x"), sink},
		"line 0":       {source, step("step", "/src/a.js", 0, "x"), sink},
		"a large line": {source, step("step", "/src/a.js", 1<<40, "x"), sink},
	} {
		if got := parse(`{"n":"q","in":"query"}`, steps...); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	long := parse("", source, step("sink", "/src/a.js", 2, strings.Repeat("ñ", 5000)))
	if long == nil || len(long.Steps[1].Code) > scans.MaxContextLine {
		t.Errorf("long line: %+v", long)
	}
}

// The routes are output of a tool too: a bad one is not kept, and the rest is.
func TestParseRoutes(t *testing.T) {
	parse := func(line string) scans.Outcome {
		t.Helper()
		out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(fakeOutput(res("py-code-injection-eval", "/src/a.py", 1, 1, 1, 2, "x"))+"\n"+line))
		if err != nil || len(out.Findings) != 1 {
			t.Fatalf("%+v, %v", out.Findings, err)
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const place = `{"f":"b.js","s":3,"e":4}`
	good := `{"m":"GET","p":"/a/:id<b>\u0000","f":"a.js","l":2,"c":[` + place + `],"t":[` + place + `],` +
		`"a":[{"n":"id","in":"path"},{"n":"","in":"query"},{"n":"x","in":"moon"},{"n":"a\u0000","in":"body"}]}`
	list := []string{good, `{"m":"USE","p":"x + 1","f":"a.js","l":3,"r":"path"}`}
	for from, to := range map[string]string{
		`"m":"GET"`: `"m":"BREW"`, `"f":"a.js"`: `"f":"/etc/passwd"`, `"l":2`: `"l":0`, `"f":"b.js"`: `"f":"../b.js"`, `"s":3`: `"s":5`,
		`"e":4`: `"e":99999999999`, `"c":[` + place + `]`: `"c":[]`, `"p":"/a`: `"p":"/` + strings.Repeat("a", 2000),
		`"t":[`: `"t":[` + strings.Repeat(place+",", 20), `"l":2,`: `"l":2,"r":"because",`,
	} {
		bad := strings.Replace(good, from, to, 1)
		if bad == good {
			t.Fatalf("%s is not there", from)
		}
		list = append(list, bad)
	}
	got := parse(`{"routes":[` + strings.Join(list, ",") + `],"total":90,"resolved":80,"partial":true}` + "\n").Routes
	lines := []scans.CodeLines{{File: "b.js", From: 3, To: 4}}
	want := &scans.Routes{Total: 90, Resolved: 80, Partial: true, List: []scans.Route{
		{Method: "GET", Path: "/a/:id<b>", File: "a.js", Line: 2, Code: lines, Texts: lines, Params: []scans.FlowParam{{Name: "id", Place: "path"}}},
		{Method: "USE", Path: "x + 1", File: "a.js", Line: 3, Reason: "path", Code: []scans.CodeLines{}, Texts: []scans.CodeLines{}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	for _, line := range []string{"", `{"routes":[`, `{"routes":[],"total":-1,"resolved":-1}`} {
		if got := parse(line).Routes; got != nil {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

func TestTooManyFlows(t *testing.T) {
	hits := func(rule string, n int) string {
		rs := make([]string, n)
		for i := range rs {
			rs[i] = res(rule, "/src/a.js", i+1, 1, i+1, 9, "x")
		}
		return strings.Join(rs, ",")
	}
	first := strings.Replace(fakeOutput(hits("js-code-injection-eval", scans.MaxFindings-1)), "a.py", "a.js", 1)
	around := fmt.Sprintf(`{"context":[{"r":1,"b":"one\n","a":""},{"r":%d,"b":"","a":""}]}`, scans.MaxFindings)
	for n, incomplete := range map[int]bool{1: false, 2: true} {
		added := "\n" + `{"flows":{"done":true,"results":[` + hits("express-xxe", n) + `]}}` + "\n" + around + "\n"
		out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(first+added))
		if err != nil {
			t.Fatal(err)
		}
		want := scans.MaxFindings
		if incomplete {
			want--
		}
		if out.FlowsIncomplete != incomplete || len(out.Findings) != want {
			t.Errorf("%d more: %d findings of %d, incomplete %v", n, len(out.Findings), want, out.FlowsIncomplete)
		}
	}
}

func TestMemoryOfTheFlows(t *testing.T) {
	line := func(done, inMemory bool) string {
		return fmt.Sprintf("%s\n"+`{"flows":{"done":%t,"first_in_memory":%t}}`, fakeOutput(), done, inMemory)
	}
	for name, c := range map[string]struct {
		stdout string
		code   int
		want   bool
	}{
		"one of them was killed": {line(false, true), 0, true},
		"the others, maybe":      {line(false, false), 0, false},
		"some process of a done": {line(true, true), 0, false},
		"the job was killed":     {line(false, true), 137, false},
		"no line":                {fakeOutput(), 0, false},
	} {
		r := jobResult(c.stdout)
		r.ExitCode = c.code
		if got := newTestTool(t).OutOfMemoryOK(r); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A flaw that both kinds of rules see is one finding.
func TestMergeWithGenericRules(t *testing.T) {
	const js = "/src/a.js"
	generic := func(line int) string {
		return res("js-sqli-string-building", js, line, 3, line, 50, fmt.Sprintf("  db.query('generic %d' + value + other + more)", line))
	}
	flow := func(line, col int) string { return res("express-sqli", js, line, col, line, col+10, "flow") }
	// A call whose callback has another, in its third line.
	outer := func(code string) string { return res("js-sqli-string-building", js, 1, 3, 4, 5, "  "+code) }
	const callback = "db.query('a' + b, (e, r) => {\n    log(r)\n    db.query('c' + d)\n  })"
	long := "db.query(" + strings.Repeat("\n", MaxSnippetLines) + "'a' + b)"
	for name, c := range map[string]struct {
		results []string
		want    []string // rule, line and what it is the same as
	}{
		"inside it":         {[]string{generic(4), flow(4, 12)}, []string{"express-sqli 4 = js-sqli-string-building 4:3   db.query('generic 4' + value + other + more)"}},
		"in any order":      {[]string{flow(4, 12), generic(4)}, []string{"express-sqli 4 = js-sqli-string-building 4:3   db.query('generic 4' + value + other + more)"}},
		"another line":      {[]string{generic(4), flow(5, 12)}, []string{"js-sqli-string-building 4", "express-sqli 5"}},
		"after it":          {[]string{generic(4), flow(4, 50)}, []string{"js-sqli-string-building 4", "express-sqli 4"}},
		"another class":     {[]string{res("js-code-injection-eval", js, 4, 3, 4, 50, "x"), flow(4, 12)}, []string{"js-code-injection-eval 4", "express-sqli 4"}},
		"another file":      {[]string{res("js-sqli-string-building", "/src/b.js", 4, 3, 4, 50, "x"), flow(4, 12)}, []string{"js-sqli-string-building 4", "express-sqli 4"}},
		"two in one":        {[]string{generic(4), flow(4, 12), flow(4, 30)}, []string{"express-sqli 4 = js-sqli-string-building 4:3   db.query('generic 4' + value + other + more)", "express-sqli 4"}},
		"in a callback":     {[]string{outer(callback), generic(3), flow(3, 14)}, []string{"js-sqli-string-building 1", "express-sqli 3 = js-sqli-string-building 3:3   db.query('generic 3' + value + other + more)"}},
		"only the callback": {[]string{outer(callback), flow(3, 14)}, []string{"js-sqli-string-building 1", "express-sqli 3"}},
		"before a callback": {[]string{outer(callback), flow(1, 12)}, []string{"express-sqli 1 = js-sqli-string-building 1:3   " + callback}},
		"in more lines":     {[]string{outer("db.query(\n    'a' +\n    b)"), flow(3, 5)}, []string{"express-sqli 3 = js-sqli-string-building 1:3   db.query(\n    'a' +\n    b)"}},
		"one in another":    {[]string{outer("db.query(\n\n  db.query('a' + b))"), generic(3), flow(3, 14)}, []string{"js-sqli-string-building 1", "express-sqli 3 = js-sqli-string-building 3:3   db.query('generic 3' + value + other + more)"}},
		"too far to see":    {[]string{res("js-sqli-string-building", js, 1, 3, 30, 5, long), flow(MaxSnippetLines+1, 2)}, []string{"js-sqli-string-building 1", fmt.Sprintf("express-sqli %d", MaxSnippetLines+1)}},
		"each with its own": {[]string{generic(4), generic(9), flow(9, 12)}, []string{"js-sqli-string-building 4", "express-sqli 9 = js-sqli-string-building 9:3   db.query('generic 9' + value + other + more)"}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(fakeOutput(c.results...)))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range out.Findings {
				s := fmt.Sprintf("%s %d", f.RuleID, f.StartLine)
				if i := f.SameAs; i != nil {
					s += fmt.Sprintf(" = %s %d:%d %s", i.RuleID, i.Line, i.Col, i.Snippet)
				}
				got = append(got, s)
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseTakesMetadataFromRules(t *testing.T) {
	r := res("py-code-injection-eval", "/src/a.py", 1, 1, 1, 5, "eval(x)")
	r = strings.Replace(r, `"message":"ignored"`, `"message":"<script>alert(1)</script>","title":"fake"`, 1)
	out, err := newTestTool(t).Parse(context.Background(), testJob(), jobResult(fakeOutput(r)))
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := LoadRules()
	want := rules["py-code-injection-eval"]
	f := out.Findings[0]
	if f.Title != want.Title || f.Description != want.Description || !slices.Equal(f.CWE, want.CWE) || f.CVSS40Vector != want.CVSS40.Vector {
		t.Fatalf("metadata not from the rule table: %+v", f)
	}
}

func TestParseCodeAround(t *testing.T) {
	r := func(line int) string { return res("py-code-injection-eval", "/src/a.py", line, 1, line, 5, "eval(x)") }
	parse := func(added string) []scans.Finding {
		t.Helper()
		out, err := newTestTool(t).Parse(context.Background(), testJob(),
			jobResult(fakeOutput(res("not-a-rule", "/src/a.py", 1, 1, 1, 2, "x"), r(3), r(9))+added))
		if err != nil {
			t.Fatal(err)
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Fatal(err)
		}
		if len(out.Findings) != 2 || out.Findings[0].Snippet != "eval(x)" {
			t.Fatalf("findings: %+v", out.Findings)
		}
		return out.Findings
	}
	fs := parse("\n" + `{"context":[{"r":1,"b":"a\n<b>\u0000\n","a":""}]}` + "\n")
	if c := fs[0].Context; c == nil || !slices.Equal(c.Before, []string{"a", "<b>"}) || len(c.After) != 0 {
		t.Fatalf("around the first: %+v", c)
	}
	if fs[1].Context != nil {
		t.Fatalf("lines of another result: %+v", fs[1].Context)
	}
	for name, added := range map[string]string{
		"none":               "\n",
		"cut":                "\n" + `{"context":[{"r":1,"b":"a`,
		"another result":     "\n" + `{"context":[{"r":7,"b":"a\n","a":""}]}`,
		"more than there is": "\n" + `{"context":[{"r":1,"b":"a\nb\nc\n","a":""}]}`,
	} {
		for _, f := range parse(added) {
			if f.Context != nil {
				t.Errorf("%s: %+v", name, f.Context)
			}
		}
	}
}

func TestParseFailures(t *testing.T) {
	tool := newTestTool(t)
	tooMany := make([]string, scans.MaxFindings+1)
	for i := range tooMany {
		tooMany[i] = res("py-code-injection-eval", "/src/a.py", 1, 1, 1, 2, "x")
	}
	cases := map[string]struct {
		res      jobs.Result
		tooLarge bool
	}{
		"exit code":      {jobs.Result{ExitCode: 2, Output: docker.Output{Stdout: []byte(fakeOutput())}}, false},
		"no output":      {jobResult(""), false},
		"not json":       {jobResult(`{"version": nope`), false},
		"trailing data":  {jobResult(fakeOutput() + `{}`), false},
		"no version":     {jobResult(`{"version":null,"results":[]}`), false},
		"start rotated":  {jobResult(`ults":[],"errors":[]}`), true},
		"leading spaces": {jobResult(" " + fakeOutput()), true},
		"too many":       {jobResult(fakeOutput(tooMany...)), true},
		"wrong types":    {jobResult(`{"version":"2.2.0","results":"x"}`), false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := tool.Parse(context.Background(), testJob(), c.res)
			if err == nil {
				t.Fatal("accepted")
			}
			if errors.Is(err, scans.ErrOutputTooLarge) != c.tooLarge {
				t.Fatalf("error %v, too large %v", err, c.tooLarge)
			}
		})
	}
}

func TestSnippet(t *testing.T) {
	long := strings.Repeat("line\n", 50)
	if got := Snippet(long); strings.Count(got, "\n") != MaxSnippetLines {
		t.Errorf("lines not capped: %d", strings.Count(got, "\n"))
	}
	wide := strings.Repeat("é", MaxSnippetBytes)
	if got := Snippet(wide); len(got) > MaxSnippetBytes || !utf8.ValidString(got) {
		t.Errorf("bytes not capped on a rune boundary: %d", len(got))
	}
	if got := Snippet("a\x00b\xffc"); got != "ab\uFFFDc" {
		t.Errorf("got %q", got)
	}
	if got := Snippet("<script>"); got != "<script>" {
		t.Errorf("snippet changed: %q (escaping belongs to the UI)", got)
	}
}

func FuzzParse(f *testing.F) {
	if b, err := os.ReadFile("testdata/scan.json"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(fakeOutput(res("py-code-injection-eval", "/src/a.py", 1, 1, 1, 2, "x"))))
	f.Add([]byte(fakeOutput(res("py-code-injection-eval", "/src/a.py", 2, 1, 2, 2, "x")) + "\n" + `{"context":[{"r":0,"b":"a\n","a":"b\nc\n"}]}` + "\n"))
	f.Add([]byte(fakeOutput() + "\n" + `{"routes":[{"m":"GET","p":"/a","f":"a.js","l":1,"c":[{"f":"a.js","s":1,"e":2}],"a":[{"n":"q","in":"query"}]}],"total":1,"resolved":1,"partial":false}`))
	f.Add([]byte(`{"version":"x","results":[{"check_id":"py-cmdi-shell","path":"/src/../x"}]}`))
	tool, err := New(testCfg, slog.New(slog.DiscardHandler))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, stdout []byte) {
		out, err := tool.Parse(context.Background(), testJob(), jobs.Result{Output: docker.Output{Stdout: stdout}})
		if err != nil {
			return
		}
		if err := scans.CheckOutcome(out); err != nil {
			t.Fatalf("invalid outcome: %v", err)
		}
		for _, fd := range out.Findings {
			if strings.HasPrefix(fd.File, "/") || slices.Contains(strings.Split(fd.File, "/"), "..") || len(fd.Snippet) > MaxSnippetBytes {
				t.Fatalf("unsafe finding: %+v", fd)
			}
		}
	})
}
