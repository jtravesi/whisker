package codelines

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// tracedApp is an application with two files, and the trace between them.
func tracedApp(t *testing.T, app, lib string) (string, []traceStep) {
	t.Helper()
	a, first := marked(t, "app.js", app)
	b, second := marked(t, "lib/db.js", lib)
	root := codeRoot(t, map[string]string{"app.js": a, "lib/db.js": b})
	trace := slices.Concat(first, second)
	for i := range trace {
		trace[i].Location.Path = root + "/" + trace[i].Location.Path
	}
	return root, trace
}

func resultAt(path string, line int64, trace []traceStep) Result {
	r := Result{CheckID: "express-sqli", Path: path, Start: Position{Line: line, Col: 1}, End: Position{Line: line, Col: 2}}
	r.Extra.Trace = trace
	return r
}

func steps(root string, f *Flow) string {
	if f == nil {
		return "none"
	}
	var b strings.Builder
	for _, s := range f.Steps {
		fmt.Fprintf(&b, "%s %s:%d %s\n", s.Kind, strings.TrimPrefix(s.Path, root+"/"), s.Line, s.Code)
	}
	return b.String()
}

const (
	callApp = "app.get('/ñ', (req, res) => {\n  const <2 through|name> = <1 source|req.query>\n    .name\n  <3 sink_in_call|find>(name)\n})\n"
	callLib = "\nexport function find (<4 parameter|value>) {\n\tconst <5 through|sql> = 'a' + value\n\n  return db.query(<6 sink|sql>)\n}\n"
)

func TestFlowBetweenFiles(t *testing.T) {
	root, trace := tracedApp(t, callApp, callLib)
	// Opengrep puts what is in the function inside the step of its call.
	call := trace[2]
	call.Children = trace[3:]
	results := []Result{resultAt(root+"/lib/db.js", 5, append(slices.Clone(trace[:2]), call)), resultAt(root+"/app.js", 1, nil)}
	missing, err := addFlows(Config{Root: root}, results, time.Now().Add(time.Minute))
	if err != nil || missing != 1 || results[1].Flow != nil {
		t.Fatalf("%d missing, %v", missing, err)
	}
	want := "source app.js:2 const name = req.query\n" + // its name is in the next line
		"step app.js:2 const name = req.query\n" +
		"step app.js:4 find(name)\n" +
		"step lib/db.js:2 export function find (value) {\n" +
		"step lib/db.js:3 const sql = 'a' + value\n" +
		"sink lib/db.js:5 return db.query(sql)\n"
	if got := steps(root, results[0].Flow); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if p := results[0].Flow.Params; len(p) != 1 || p[0] != (Param{Name: "name", In: "query"}) {
		t.Errorf("parameters: %+v", p)
	}
	if results[0].Extra.Trace != nil {
		t.Error("Opengrep's trace is still there")
	}
}

// What cannot be trusted leaves a result without its flow, never without the
// result.
func TestBadTraces(t *testing.T) {
	for name, change := range map[string]func(root string, r *Result, trace []traceStep) []traceStep{
		"no source":        func(_ string, _ *Result, s []traceStep) []traceStep { return s[1:] },
		"empty":            func(_ string, _ *Result, _ []traceStep) []traceStep { return nil },
		"outside the root": func(_ string, _ *Result, s []traceStep) []traceStep { s[1].Location.Path = "/etc/passwd"; return s },
		"up":               func(root string, _ *Result, s []traceStep) []traceStep { s[0].Location.Path = root + "/../a"; return s },
		"no file": func(root string, _ *Result, s []traceStep) []traceStep {
			s[3].Location.Path = root + "/gone.js"
			return s
		},
		"a folder":      func(root string, _ *Result, s []traceStep) []traceStep { s[3].Location.Path = root + "/lib"; return s },
		"other code":    func(_ string, _ *Result, s []traceStep) []traceStep { s[4].Content = "other"; return s },
		"negative":      func(_ string, _ *Result, s []traceStep) []traceStep { s[0].Location.Start.Offset = -1; return s },
		"after the end": func(_ string, _ *Result, s []traceStep) []traceStep { s[2].Location.End.Offset = 1 << 40; return s },
		"backwards": func(_ string, _ *Result, s []traceStep) []traceStep {
			s[2].Location.End.Offset = s[2].Location.Start.Offset - 1
			return s
		},
		"result in no file": func(root string, r *Result, s []traceStep) []traceStep { r.Path = root + "/gone.js"; return s },
	} {
		t.Run(name, func(t *testing.T) {
			root, trace := tracedApp(t, callApp, callLib)
			r := resultAt(root+"/lib/db.js", 5, nil)
			r.Extra.Trace = change(root, &r, trace)
			results := []Result{r}
			missing, err := addFlows(Config{Root: root}, results, time.Now().Add(time.Minute))
			if err != nil || missing != 1 || results[0].Flow != nil {
				t.Fatalf("%d missing, %v: %s", missing, err, steps(root, results[0].Flow))
			}
		})
	}
	root, trace := tracedApp(t, callApp, callLib)
	results := []Result{resultAt(root+"/lib/db.js", 5, trace)}
	if missing, err := addFlows(Config{Root: root}, results, time.Now().Add(-time.Second)); err != nil || missing != 1 || results[0].Flow != nil {
		t.Errorf("without time: %d missing, %v", missing, err)
	}
}

func TestLongFlow(t *testing.T) {
	var b strings.Builder
	b.WriteString("run(<1 source|req.query>.a)\n")
	for i := range MaxSteps + 5 {
		fmt.Fprintf(&b, "<2 through|v%d> = %s\n", i, strings.Repeat("ñ", MaxLine))
	}
	b.WriteString("exec(<3 sink|v>)")
	root, trace := tracedApp(t, b.String(), "")
	results := []Result{resultAt(root+"/app.js", MaxSteps+7, trace)}
	if _, err := addFlows(Config{Root: root}, results, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f := results[0].Flow
	if f == nil || len(f.Steps) != MaxSteps+2 || f.Steps[0].Code != "req.query.a" || f.Steps[MaxSteps+1].Code != "exec(v)" || len(f.Steps[1].Code) > MaxLine {
		t.Fatalf("got %s", steps(root, f))
	}
}

// Calls without end are read up to a limit.
func TestDeepTrace(t *testing.T) {
	s := traceStep{Kind: "through_call"}
	for range 3000 {
		s = traceStep{Kind: "through_call", Children: []traceStep{s}}
	}
	if n := len(flatten([]traceStep{s, s}, nil)); n != maxTrace {
		t.Fatalf("%d steps", n)
	}
}

func TestSourceExpression(t *testing.T) {
	for code, want := range map[string]string{
		"x(<1 source|req.query>.name.trim())":             "req.query.name",
		"x(<1 source|req.query>?.name)":                   "req.query?.name",
		"x(<1 source|req.query>['a b'])":                  "req.query['a b']",
		"x(<1 source|req.query>?.['a'])":                  "req.query?.['a']",
		"x(<1 source|req.body>[key])":                     "req.body",
		"x(<1 source|req.body>.toString())":               "req.body",
		"x(<1 source|req.body>!.a)":                       "req.body",
		"x((<1 source|req.body> as A).b)":                 "req.body",
		"x(<1 source|req.get('a')>)":                      "req.get('a')",
		"({ body: <1 source|{\n  a = 'secret' }> }) => 1": "({ body: {",
		"x(<1 source|req.query>":                          "req.query",
	} {
		src, trace := marked(t, "a.js", code)
		f := &sourceFile{file: newFile([]byte(src))}
		if got := f.expression(trace[0]); got != want {
			t.Errorf("%q: got %q, want %q", code, got, want)
		}
	}
}

// The results matter more than the paths of their values.
func TestFlowsThatDoNotFit(t *testing.T) {
	r := resultAt("/src/a.js", 1, nil)
	r.Flow = &Flow{Steps: []Step{{StepSource, "/src/a.js", 1, strings.Repeat("x", 300)}, {StepSink, "/src/a.js", 1, "y"}}}
	f := Flows{Done: true, Results: []Result{r}}
	for left, want := range map[int]string{5000: `"flow":`, 400: `"check_id":`, 50: ""} {
		var out bytes.Buffer
		if n, err := writeFlows(f, left, &out); err != nil || n != out.Len() || n > left {
			t.Fatalf("%d: wrote %d of %d, %v", left, n, out.Len(), err)
		}
		if got := out.String(); !strings.Contains(got, want) || (want == "") != (got == "") || left < 5000 && strings.Contains(got, `"flow":`) {
			t.Errorf("%d: %s", left, got)
		}
	}
	if f.Results[0].Flow == nil {
		t.Error("the caller's results changed")
	}
}
