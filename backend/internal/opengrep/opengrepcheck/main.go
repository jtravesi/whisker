// Command opengrepcheck tests the adapter against the real Opengrep image, as
// part of `make check` (check-rules in the Makefile):
//
//	opengrepcheck args    writes the command line of a job
//	opengrepcheck verify  reads, from its input, what the job wrote about the
//	                      application in app/
//
// The tests of the rules only have one file each. This is what they cannot
// see: values that go from one file to another.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/opengrep/codelines"
	"github.com/jtravesi/whisker/backend/internal/scans"
)

// want is what the application has: rule, file and line, and the generic
// rule whose vulnerability it is. Then, for the rules that follow values, the
// parameter and the lines from the source to the sink.
var want = []string{
	"express-open-redirect orphan.js:4 (js-open-redirect-request) to@query > orphan.js:4 > orphan.js:4",
	"express-sqli lib/run.ts:4 id@path > routes/items.ts:5 > routes/items.ts:6 > services/items.ts:4 > services/items.ts:5 > lib/run.ts:3 > lib/run.ts:4",
	"express-sqli services/users.js:5 (js-sqli-string-building) name@query > server.js:8 > server.js:8 > services/users.js:4 > services/users.js:5",
	"js-sqli-string-building services/users.js:10",
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: opengrepcheck args|verify")
		os.Exit(2)
	}
	run := map[string]func() error{"args": args, "verify": verify}[os.Args[1]]
	if run == nil {
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "opengrepcheck:", err)
		os.Exit(1)
	}
}

func tool() (*opengrep.Tool, error) {
	return opengrep.New(opengrep.Config{
		Image: "whisker-opengrep:local", Timeout: 5 * time.Minute, MemoryBytes: 2 << 30, NanoCPUs: 2e9,
		MaxOutputBytes: 32 << 20, FileTimeout: 30 * time.Second, MaxFileBytes: 1 << 20,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
}

func args() error {
	t, err := tool()
	if err != nil {
		return err
	}
	spec, err := t.Spec(scans.ToolJob{CodeVolume: "code"})
	if err != nil {
		return err
	}
	_, err = fmt.Println(strings.Join(spec.Cmd, " "))
	return err
}

func verify() error {
	out, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	_, line, _ := codelines.Split(out)
	if line == nil {
		return errors.New("nothing about the rules that follow values")
	}
	flows, err := codelines.ReadFlows(line)
	if err != nil {
		return err
	}
	if !flows.Done || !flows.FirstInMemory {
		return fmt.Errorf("the rules that follow values: done %v, the others in memory %v", flows.Done, flows.FirstInMemory)
	}
	t, err := tool()
	if err != nil {
		return err
	}
	res, err := t.Parse(context.Background(), scans.ToolJob{}, jobs.Result{Output: docker.Output{Stdout: out}})
	if err != nil {
		return err
	}
	if err := scans.CheckOutcome(res); err != nil {
		return err
	}
	if res.FlowsIncomplete || len(res.Unanalysed) > 0 {
		return fmt.Errorf("incomplete: %v %q", res.FlowsIncomplete, res.Unanalysed)
	}
	var got []string
	for _, f := range res.Findings {
		s := fmt.Sprintf("%s %s:%d", f.RuleID, f.File, f.StartLine)
		if f.SameAs != nil {
			s += " (" + f.SameAs.RuleID + ")"
		}
		if f.Context == nil {
			s += " without the lines around"
		}
		if w := f.Flow; w != nil {
			for _, p := range w.Params {
				s += " " + p.Name + "@" + p.Place
			}
			for _, x := range w.Steps {
				s += fmt.Sprintf(" > %s:%d", x.File, x.Line)
			}
		}
		got = append(got, s)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("found:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	fmt.Printf("values followed between files: %d findings\n", len(got))
	return nil
}
