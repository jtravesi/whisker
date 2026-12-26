package codelines

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const flowRules = "/rules/express"

// fakeFlows is a run of the false Opengrep with the rules that follow values.
// Its file says how it goes: its arguments are written next to it.
// largeWithTraces starts an output that does not fit with the traces.
const largeWithTraces = "large with traces"

func fakeFlows(path string) {
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(path+".args", []byte(strings.Join(os.Args[1:], " ")), 0o600); err != nil { //nolint:gosec // a file of the test
		panic(err)
	}
	if small, ok := bytes.CutPrefix(b, []byte(largeWithTraces)); ok {
		if b = small; slices.Contains(os.Args, "--dataflow-traces") {
			b = bytes.Repeat([]byte(" "), 2<<20)
		}
	}
	switch string(b) {
	case "fails":
		os.Exit(2)
	case "hangs":
		time.Sleep(time.Hour)
	}
	_, _ = os.Stdout.Write(b)
	os.Exit(0)
}

type flowsRun struct {
	// first is what the other rules say, and within and between, those that
	// follow values. Empty: nothing.
	first, within, between string
	limit                  int
	kept                   int
	time                   time.Duration
	events                 string // of the memory; empty: it cannot be read
}

func (r flowsRun) run(t *testing.T, root string) (code int, stdout string, args [2]string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "out")
	for name, text := range map[string]string{file: r.first, file + ".within": r.within, file + ".between": r.between} {
		if text == "" {
			text = "{}"
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := memoryEvents
	memoryEvents = filepath.Join(dir, "events")
	defer func() { memoryEvents = old }()
	if r.events != "" {
		if err := os.WriteFile(memoryEvents, []byte(r.events), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(fakeEnv, file)
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if r.limit == 0 {
		r.limit = 1 << 20
	}
	if r.kept == 0 {
		r.kept = 1 << 20
	}
	if r.time == 0 {
		r.time = time.Minute
	}
	var out, errs bytes.Buffer
	code, err = Run(context.Background(), Config{
		Tool: self, Root: root, MaxOutput: r.limit, MaxKept: r.kept, Deadline: time.Now().Add(r.time), FlowRules: flowRules, FlowMemory: 1536,
	}, []string{"0", "--verbose", "--config", "/rules/generic", "--max-memory", "768", "--jobs", "2", root}, &out, &errs, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{".within.args", ".between.args"} {
		ran, _ := os.ReadFile(file + name) //nolint:gosec // a file of the test
		args[i] = string(ran)
	}
	return code, out.String(), args
}

const goodMemory = "low 0\noom 0\noom_kill 0\n"

func hitJSON(root, rule, path string, line, col int) string {
	return fmt.Sprintf(`{"check_id":%q,"path":%q,"start":{"line":%d,"col":%d},"end":{"line":%d,"col":%d},"extra":{"lines":"code of %s","metavars":{}}}`,
		rule, root+"/"+path, line, col, line, col+4, path)
}

func outputJSON(root string, scanned []string, errs string, hits ...string) string {
	paths := make([]string, len(scanned))
	for i, p := range scanned {
		paths[i] = fmt.Sprintf("%q", root+"/"+p)
	}
	return fmt.Sprintf(`{"version":"2.2.0","results":[%s],"errors":[%s],"paths":{"scanned":[%s]}}`,
		strings.Join(hits, ","), errs, strings.Join(paths, ","))
}

func toolErr(kind, path string) string {
	return fmt.Sprintf(`{"type":%s,"path":%q,"message":"what happened"}`, kind, path)
}

func TestFlows(t *testing.T) {
	root := codeRoot(t, map[string]string{"app.js": "one\ntwo\nthree\n", "lib/db.ts": "four\nfive\nsix\n"})
	both := []string{"app.js", "lib/db.ts"}
	first := outputJSON(root, both, "", hitJSON(root, "js-sqli", "app.js", 2, 1))
	// What no run can read, and notes: neither makes it incomplete.
	broken := toolErr(`["PartialParsing",[{"path":"x"}]]`, root+"/bad.js") + "," + toolErr(`"Syntax error"`, root+"/worse.js")
	within := outputJSON(root, both, broken+","+toolErr(`"Timeout"`, root+"/app.js"), hitJSON(root, "express-sqli", "app.js", 2, 1))
	between := outputJSON(root, both[:1], broken+`,{"type":"SemgrepWarning","message":"a note"}`,
		hitJSON(root, "express-sqli", "app.js", 2, 1), // it is known
		hitJSON(root, "express-sqli", "lib/db.ts", 2, 1),
		hitJSON(root, "express-sqli", "lib/db.ts", 2, 1),
		hitJSON(root, "express-xxe", "app.js", 2, 1))
	code, stdout, args := flowsRun{first: first, within: within, between: between, events: goodMemory}.run(t, root)
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if want := [2]string{
		"0 --dataflow-traces --config /rules/express --max-memory 768 --jobs 2 " + root,
		"0 --enable-interfile --dataflow-traces --config /rules/express --max-memory 1536 --jobs 2 " + root,
	}; args != want {
		t.Errorf("arguments %q, want %q", args, want)
	}
	parts := Split([]byte(stdout))
	tool, line, around := parts.Tool, parts.Flows, parts.Around
	if string(tool) != first {
		t.Fatalf("the first run changed: %s", tool)
	}
	f, err := ReadFlows(line)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range f.Results {
		got = append(got, r.CheckID+" "+r.Path+" "+r.Extra.Lines)
	}
	if want := []string{
		"express-sqli " + root + "/app.js code of app.js",
		"express-sqli " + root + "/lib/db.ts code of lib/db.ts",
		"express-xxe " + root + "/app.js code of app.js",
	}; !slices.Equal(got, want) || !f.Done || !f.FirstInMemory ||
		!slices.Equal(f.Failed, []string{root + "/bad.js", root + "/worse.js", root + "/app.js"}) {
		t.Fatalf("flows: %+v", f)
	}
	lines, err := Read(around, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 4 || lines[2].Before != "four\n" || lines[2].After != "six\n" || lines[3].Before != "one\n" {
		t.Fatalf("around: %+v", lines)
	}
}

// The results matter more than the paths of their values.
func TestTracesThatDoNotFit(t *testing.T) {
	root := codeRoot(t, map[string]string{"app.js": "one\ntwo\n"})
	js := outputJSON(root, []string{"app.js"}, "", hitJSON(root, "js-sqli", "app.js", 1, 1))
	within := outputJSON(root, []string{"app.js"}, "", hitJSON(root, "express-xxe", "app.js", 1, 1))
	between := outputJSON(root, []string{"app.js"}, "", hitJSON(root, "express-sqli", "app.js", 2, 1))
	_, stdout, args := flowsRun{first: js, within: largeWithTraces + within, between: largeWithTraces + between, events: goodMemory}.run(t, root)
	line := Split([]byte(stdout)).Flows
	f, err := ReadFlows(line)
	if err != nil || !f.Done || len(f.Results) != 2 {
		t.Fatalf("%+v, %v", f, err)
	}
	for _, a := range args {
		if strings.Contains(a, "--dataflow-traces") {
			t.Errorf("the last run still asks for them: %s", a)
		}
	}
}

func TestIncompleteFlows(t *testing.T) {
	root := codeRoot(t, map[string]string{"app.js": "one\ntwo\n"})
	js := outputJSON(root, []string{"app.js"}, "", hitJSON(root, "js-sqli", "app.js", 1, 1))
	good := outputJSON(root, []string{"app.js"}, "", hitJSON(root, "express-xxe", "app.js", 1, 1))
	with := func(errs string) string { return outputJSON(root, []string{"app.js"}, errs) }
	for name, c := range map[string]struct {
		run    flowsRun
		runs   int // of the rules that follow values
		found  int
		noLine bool
	}{
		"it fails":                {run: flowsRun{first: js, within: "fails", between: good}, runs: 1},
		"it fails between files":  {run: flowsRun{first: js, within: good, between: "fails"}, runs: 2, found: 1},
		"no time":                 {run: flowsRun{first: js, within: good, between: "hangs", time: 2 * time.Second}, runs: 2, found: 1},
		"not JSON":                {run: flowsRun{first: js, within: good, between: "{"}, runs: 2, found: 1},
		"too large":               {run: flowsRun{first: js, within: good, between: good + strings.Repeat(" ", 1000), kept: len(js) + 500}, runs: 2, found: 1},
		"a rule without memory":   {run: flowsRun{first: js, between: with(`{"type":"Out of memory","message":"x"}`)}, runs: 2},
		"a rule without time":     {run: flowsRun{first: js, between: with(toolErr(`"Timeout"`, root+"/app.js"))}, runs: 2},
		"an error it cannot name": {run: flowsRun{first: js, between: with(`{"type":7}`)}, runs: 2},
		"an error of no file":     {run: flowsRun{first: js, within: with(`{"type":"Fatal error"}`), between: good}, runs: 1},
		"no room for it":          {run: flowsRun{first: js, within: good, limit: len(js) + 40}, runs: 2, noLine: true},
		"the first too large":     {run: flowsRun{first: js, within: good, kept: 10}, noLine: true},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			c.run.events = goodMemory
			code, stdout, args := c.run.run(t, root)
			if code != 0 || !strings.HasPrefix(stdout, c.run.first) {
				t.Fatalf("code %d, output %s", code, stdout)
			}
			if (args[0] != "") != (c.runs > 0) || (args[1] != "") != (c.runs > 1) {
				t.Errorf("runs: %q", args)
			}
			if time.Since(start) > 30*time.Second {
				t.Error("it did not stop in time")
			}
			line := Split([]byte(stdout)).Flows
			if c.noLine {
				if line != nil {
					t.Fatalf("line: %s", line)
				}
				return
			}
			// What it has is not lost.
			f, err := ReadFlows(line)
			if err != nil || f.Done || len(f.Results) != c.found || !f.FirstInMemory {
				t.Fatalf("flows: %+v, %v", f, err)
			}
		})
	}
}

func TestNoFilesWithFlows(t *testing.T) {
	root := codeRoot(t, map[string]string{"app.py": "one\n"})
	_, stdout, args := flowsRun{first: outputJSON(root, []string{"app.py"}, ""), within: "fails", events: goodMemory}.run(t, root)
	line := Split([]byte(stdout)).Flows
	if f, err := ReadFlows(line); err != nil || !f.Done || args != [2]string{} {
		t.Fatalf("flows: %+v, %v, runs %q", f, err, args)
	}
	if line := Split([]byte(stdout)).Routes; line != nil {
		t.Fatalf("routes: %s", line)
	}
}

func TestMemoryOfTheFirstRun(t *testing.T) {
	root := codeRoot(t, map[string]string{"app.js": "one\n"})
	out := outputJSON(root, []string{"app.js"}, "")
	// A process of the first run was killed: files may be missing.
	code, _, args := flowsRun{first: out, events: "oom_kill 1\n"}.run(t, root)
	if code != 137 || args != [2]string{} {
		t.Fatalf("code %d, runs %q", code, args)
	}
	for _, events := range []string{"", "low 0\n"} {
		_, stdout, _ := flowsRun{first: out, events: events}.run(t, root)
		line := Split([]byte(stdout)).Flows
		if f, err := ReadFlows(line); err != nil || !f.Done || f.FirstInMemory {
			t.Fatalf("%q: %+v, %v", events, f, err)
		}
	}
}
