package codelines

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The test binary is also the false Opengrep: with this variable it writes
// that file to its output and exits with the code in its first argument.
const fakeEnv = "CODELINES_TEST_OUTPUT"

func TestMain(m *testing.M) {
	if path := os.Getenv(fakeEnv); path != "" {
		if slices.Contains(os.Args, "--enable-interfile") {
			fakeFlows(path + ".between")
		}
		if slices.Contains(os.Args, flowRules) {
			fakeFlows(path + ".within")
		}
		b, err := os.ReadFile(path) //nolint:gosec // a file of the test
		if err != nil {
			panic(err)
		}
		_, _ = os.Stdout.Write(b)
		_, _ = os.Stderr.WriteString("log")
		if os.Args[1] == "killed" {
			p, _ := os.FindProcess(os.Getpid())
			_ = p.Kill()
			select {}
		}
		var code int
		_, _ = fmt.Sscan(os.Args[1], &code)
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type hit struct {
	path       string
	start, end int
}

func toolOutput(root string, hits ...hit) string {
	rs := make([]string, len(hits))
	for i, h := range hits {
		p, _ := json.Marshal(filepath.Join(root, h.path))
		if filepath.IsAbs(h.path) || strings.HasPrefix(h.path, "..") {
			p, _ = json.Marshal(h.path)
			if !filepath.IsAbs(h.path) {
				p, _ = json.Marshal(root + "/" + h.path)
			}
		}
		rs[i] = fmt.Sprintf(`{"path":%s,"start":{"line":%d,"col":1},"end":{"line":%d,"col":2}}`, p, h.start, h.end)
	}
	return `{"version":"2.2.0","results":[` + strings.Join(rs, ",") + `]}`
}

func run(t *testing.T, root, tool, arg string, limit int) (code int, stdout, stderr string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(file, []byte(tool), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv, file)
	t.Setenv("GORACE", "atexit_sleep_ms=0") // or each run waits a second at its end
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code, err = Run(context.Background(), Config{Tool: self, Root: root, MaxOutput: limit, MaxKept: 1 << 20, Deadline: time.Now().Add(time.Minute)}, []string{arg}, &out, &errs, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errs.String()
}

func codeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "src")
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestLinesAroundResults(t *testing.T) {
	long := strings.Repeat("é", MaxLine)
	root := codeRoot(t, map[string]string{
		"ten":        "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n",
		"no-newline": "1\n2",
		"windows":    "1\r\n2\r\n3\r\n",
		"empty":      "\n2\n\n",
		"one":        "x\n",
		"long":       long + "\n2\n<b>&\n",
		"latin1":     "caf\xe9\n2\n",
		"binary":     "1\n2\x00\n3\n",
		"huge":       "1\n2\n" + strings.Repeat("x", maxFile),
		"dir/file":   "1\n2\n",
	})
	for link, to := range map[string]string{"link": "ten", "out": "/etc/passwd", "outdir": "/etc"} {
		if err := os.Symlink(to, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	cut := strings.Repeat("é", (MaxLine-len(cutMark))/2) + cutMark
	type sides struct{ before, after []string }
	cases := []struct {
		hit  hit
		want *sides // nil: no lines
	}{
		{hit{"ten", 7, 7}, &sides{[]string{"2", "3", "4", "5", "6"}, []string{"8", "9", "10"}}},
		{hit{"ten", 1, 1}, &sides{[]string{}, []string{"2", "3", "4", "5", "6"}}},
		{hit{"ten", 3, 9}, &sides{[]string{"1", "2"}, []string{"10"}}},
		{hit{"no-newline", 1, 1}, &sides{[]string{}, []string{"2"}}},
		{hit{"no-newline", 2, 2}, &sides{[]string{"1"}, []string{}}},
		{hit{"windows", 2, 2}, &sides{[]string{"1"}, []string{"3"}}},
		{hit{"empty", 2, 2}, &sides{[]string{""}, []string{""}}},
		{hit{"one", 1, 1}, &sides{[]string{}, []string{}}},
		{hit{"long", 2, 2}, &sides{[]string{cut}, []string{"<b>&"}}},
		{hit{"latin1", 2, 2}, &sides{[]string{"caf\uFFFD"}, []string{}}},
		{hit{"dir/file", 2, 2}, &sides{[]string{"1"}, []string{}}},
		{hit{"binary", 1, 1}, nil},
		{hit{"huge", 1, 1}, nil},
		{hit{"ten", 11, 11}, nil},
		{hit{"ten", 0, 1}, nil},
		{hit{"ten", 3, 2}, nil},
		{hit{"missing", 1, 1}, nil},
		{hit{"dir", 1, 1}, nil},
		{hit{"link", 1, 1}, nil},
		{hit{"out", 1, 1}, nil},
		{hit{"outdir/passwd", 1, 1}, nil},
		{hit{"/etc/passwd", 1, 1}, nil},
		{hit{"../../../../../../etc/passwd", 1, 1}, nil},
	}
	hits := make([]hit, len(cases))
	for i, c := range cases {
		hits[i] = c.hit
	}
	tool := toolOutput(root, hits...) + "\n"
	code, stdout, stderr := run(t, root, tool, "0", 1<<20)
	if code != 0 || stderr != "log" || !strings.HasPrefix(stdout, tool) {
		t.Fatalf("code %d, stderr %q, output %.200q", code, stderr, stdout)
	}
	parts := Split([]byte(stdout))
	own, added := parts.Tool, parts.Around
	if strings.TrimSpace(string(own)) != strings.TrimSpace(tool) || added == nil {
		t.Fatalf("not split: %.200q", stdout)
	}
	all, err := Read(added, len(cases))
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		a, ok := all[i]
		if ok != (c.want != nil) {
			t.Errorf("%v: has lines %v", c.hit, ok)
			continue
		}
		if !ok {
			continue
		}
		if b, a := Clean(a.Before), Clean(a.After); !slices.Equal(b, c.want.before) || !slices.Equal(a, c.want.after) {
			t.Errorf("%v: got %.80q and %.80q", c.hit, b, a)
		}
	}
}

// The lines never take the output over its limit, nor from Opengrep.
func TestLinesFitInTheOutput(t *testing.T) {
	root := codeRoot(t, map[string]string{"a": strings.Repeat("some code\n", 100)})
	var hits []hit
	for i := range 20 {
		hits = append(hits, hit{"a", i + 10, i + 10})
	}
	tool := toolOutput(root, hits...)
	some := false
	for limit := len(tool) - 1; limit < len(tool)+4000; limit += 97 {
		code, stdout, _ := run(t, root, tool, "0", limit)
		if code != 0 || !strings.HasPrefix(stdout, tool) {
			t.Fatalf("limit %d: Opengrep's output changed", limit)
		}
		if len(stdout) > max(limit, len(tool)) {
			t.Fatalf("%d bytes over a limit of %d", len(stdout), limit)
		}
		if added := Split([]byte(stdout)).Around; added != nil {
			all, err := Read(added, len(hits))
			if err != nil {
				t.Fatal(err)
			}
			some = some || (len(all) > 0 && len(all) < len(hits))
		}
	}
	if !some {
		t.Error("no limit left only some results without lines")
	}
}

// Without time or memory for the lines, the results still come out.
func TestNoTimeOrMemoryForTheLines(t *testing.T) {
	root := codeRoot(t, map[string]string{"a": "1\n2\n"})
	tool := toolOutput(root, hit{"a", 1, 1})
	file := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(file, []byte(tool), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv, file)
	t.Setenv("GORACE", "atexit_sleep_ms=0") // or each run waits a second at its end
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	for name, tc := range map[string]struct {
		cfg   Config
		lines int
	}{
		"both":      {Config{MaxKept: len(tool), Deadline: later}, 1},
		"no time":   {Config{MaxKept: len(tool), Deadline: time.Now().Add(-time.Second)}, 0},
		"no memory": {Config{MaxKept: len(tool) - 1, Deadline: later}, 0},
	} {
		tc.cfg.Tool, tc.cfg.Root, tc.cfg.MaxOutput = self, root, 1<<20
		var out bytes.Buffer
		code, err := Run(context.Background(), tc.cfg, []string{"0"}, &out, &bytes.Buffer{}, slog.New(slog.DiscardHandler))
		if err != nil || code != 0 || !strings.HasPrefix(out.String(), tool) {
			t.Fatalf("%s: code %d, %v, output %q", name, code, err, out.String())
		}
		var all map[int]Around
		if added := Split(out.Bytes()).Around; added != nil {
			if all, err = Read(added, 1); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if len(all) != tc.lines {
			t.Errorf("%s: lines of %d results", name, len(all))
		}
	}
}

func TestOpengrepFailuresPassThrough(t *testing.T) {
	root := codeRoot(t, map[string]string{"a": "1\n2\n"})
	tool := toolOutput(root, hit{"a", 1, 1})
	for arg, want := range map[string]int{"2": 2, "killed": 137} {
		if code, stdout, _ := run(t, root, tool, arg, 1<<20); code != want || stdout != tool {
			t.Errorf("%s: code %d, output %q", arg, code, stdout)
		}
	}
	for _, odd := range []string{"", "not json", `{"version":"2.2.0","results":[]}`} {
		if code, stdout, _ := run(t, root, odd, "0", 1<<20); code != 0 || stdout != odd {
			t.Errorf("%q: code %d, output %q", odd, code, stdout)
		}
	}
	if code, stdout, _ := run(t, filepath.Join(root, "gone"), tool, "0", 1<<20); code != 0 || stdout != tool {
		t.Errorf("no code: code %d, output %q", code, stdout)
	}
	_, err := Run(context.Background(), Config{Tool: "/nonexistent", Root: root, MaxOutput: 1}, nil, &bytes.Buffer{}, &bytes.Buffer{}, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Error("a missing Opengrep is not an error")
	}
}

func TestReadRefusesBadLists(t *testing.T) {
	for name, added := range map[string]string{
		"cut":          `{"context":[{"r":0,"b":"x`,
		"no end":       `{"context":[{"r":0}`,
		"negative":     `{"context":[{"r":-1}]}`,
		"unknown":      `{"context":[{"r":2}]}`,
		"repeated":     `{"context":[{"r":0},{"r":0}]}`,
		"too many":     `{"context":[{"r":0},{"r":1},{"r":0}]}`,
		"wrong type":   `{"context":[{"r":0,"b":["x"]}]}`,
		"not a result": `{"context":["x"]}`,
	} {
		if _, err := Read([]byte(added), 2); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if all, err := Read([]byte(`{"context":[]}`), 0); err != nil || len(all) != 0 {
		t.Errorf("empty list: %v %v", all, err)
	}
}

func TestClean(t *testing.T) {
	if got := Clean(strings.Repeat("x\n", 50)); len(got) != Lines {
		t.Errorf("%d lines", len(got))
	}
	if got := Clean("a\x00b\xff\n\nc"); !slices.Equal(got, []string{"ab\uFFFD", "", "c"}) {
		t.Errorf("got %q", got)
	}
	if got := Clean(""); got == nil || len(got) != 0 {
		t.Errorf("got %#v", got)
	}
	for _, line := range []string{strings.Repeat("\xffa", MaxLine/2), strings.Repeat("x", MaxLine+1), "x" + strings.Repeat("é", MaxLine)} {
		got := Clean(line)[0]
		if len(got) > MaxLine || !utf8.ValidString(got) || !strings.HasSuffix(got, cutMark) {
			t.Errorf("cut to %d bytes: %q", len(got), got)
		}
		if again := Clean(got)[0]; again != got {
			t.Errorf("cut twice: %q", again)
		}
	}
	if got := Clean(strings.Repeat("x", MaxLine))[0]; len(got) != MaxLine || strings.HasSuffix(got, cutMark) {
		t.Errorf("a line that fits was cut: %q", got)
	}
}
