package codelines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Position is a place in a file, counted from 1.
type Position struct {
	Line int64 `json:"line"`
	Col  int64 `json:"col"`
}

// Result is the part of one of Opengrep's results that whisker reads.
type Result struct {
	CheckID string   `json:"check_id"`
	Path    string   `json:"path"`
	Start   Position `json:"start"`
	End     Position `json:"end"`
	Extra   struct {
		Lines string `json:"lines"`
		// Trace is Opengrep's own, which Run turns into Flow.
		Trace []traceStep `json:"dataflow_trace,omitempty"`
	} `json:"extra"`
	// Flow is only there in the results of the rules that follow values.
	Flow *Flow `json:"flow,omitempty"`
}

// Flows is what the rules that follow values add. They run apart from the
// others: they are slower, and what they cannot finish must not take away
// what the others found.
type Flows struct {
	// Done: they ran until the end and all that they found is here.
	Done bool `json:"done"`
	// FirstInMemory: the run of the other rules did not lose any process for
	// lack of memory, so if the job did, it was one of these.
	FirstInMemory bool `json:"first_in_memory"`
	// Results come after those of the other rules in the numbering of Around.
	Results []Result `json:"results"`
	// Failed are the files with errors.
	Failed []string `json:"failed"`
}

// flowsPrefix starts the line with them.
var flowsPrefix = []byte(`{"flows":`)

// flowExtensions are those of the languages whose rules follow values.
var flowExtensions = map[string]bool{
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true,
}

// HasFlows says whether the rules that follow values read a file.
func HasFlows(file string) bool { return flowExtensions[strings.ToLower(path.Ext(file))] }

// ReadFlows reads the line of the rules that follow values. It is as
// untrusted as the rest of the output (SEC-15).
func ReadFlows(added []byte) (Flows, error) {
	var line struct {
		Flows Flows `json:"flows"`
	}
	err := json.Unmarshal(added, &line)
	return line.Flows, err
}

// parsed is the part of Opengrep's output that this package reads.
type parsed struct {
	Results []Result    `json:"results"`
	Errors  []toolError `json:"errors"`
	Paths   struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

type toolError struct {
	Path string `json:"path"`
	// Type is a text, or a list that starts with it.
	Type    json.RawMessage `json:"type"`
	Message string          `json:"message"`
}

func (e toolError) kind() string {
	var list []json.RawMessage
	raw := e.Type
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		raw = list[0]
	}
	var s string
	_ = json.Unmarshal(raw, &s) // of another type: no kind
	return s
}

// harmless are the errors of a run between files that take nothing away:
// code that no run can read, whose file is in Failed, and notes about how
// far it goes.
var harmless = map[string]bool{
	"Syntax error": true, "Lexical error": true, "Other syntax error": true, "PartialParsing": true, "SemgrepWarning": true,
}

// flows runs Opengrep with only the rules that follow values: first within
// each file, and then between files, which leaves out the files that no other
// one uses. first is what the other rules said, and what is left of the job's
// time bounds both. With an error, what it returns is what it has so far.
func flows(ctx context.Context, cfg Config, args []string, first parsed, stderr io.Writer) (Flows, error) {
	out := Flows{Results: []Result{}, Failed: []string{}}
	if !slices.ContainsFunc(first.Paths.Scanned, HasFlows) {
		out.Done = true
		return out, nil
	}
	limit := cfg.Deadline.Add(-maxTime)
	if half := time.Now().Add(time.Until(cfg.Deadline) / 2); half.After(limit) {
		limit = half // short jobs, as in tests
	}
	ctx, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	type key struct {
		rule, path string
		start, end Position
	}
	had := map[key]bool{}
	failed := map[string]bool{}
	for _, between := range []bool{false, true} {
		run, err := runFlows(ctx, cfg, flowArgs(args, cfg, between, true), stderr)
		if errors.Is(err, errTooLarge) {
			// The traces are most of it, and the results matter more.
			run, err = runFlows(ctx, cfg, flowArgs(args, cfg, between, false), stderr)
		}
		if err != nil {
			return out, fmt.Errorf("between files %t: %w", between, err)
		}
		for _, r := range run.Results {
			if k := (key{r.CheckID, r.Path, r.Start, r.End}); !had[k] {
				had[k] = true
				out.Results = append(out.Results, r)
			}
		}
		for _, e := range run.Errors {
			if e.Path != "" && !failed[e.Path] {
				failed[e.Path] = true
				out.Failed = append(out.Failed, e.Path)
			}
			// Between files, a rule that stops in one of them may lose
			// flaws in any other. In a file alone, only in that one.
			if !harmless[e.kind()] && (between || e.Path == "") {
				err = fmt.Errorf("between files %t: %.200s", between, e.Message)
			}
		}
		if err != nil {
			return out, err
		}
	}
	out.Done = true
	return out, nil
}

var errTooLarge = errors.New("its output is too large")

// runFlows runs Opengrep once and reads its output.
func runFlows(ctx context.Context, cfg Config, args []string, stderr io.Writer) (parsed, error) {
	kept := &keeper{limit: cfg.MaxKept}
	cmd := exec.CommandContext(ctx, cfg.Tool, args...) //nolint:gosec // the image's program, with the worker's arguments
	cmd.Stdout, cmd.Stderr = kept, stderr
	// Opengrep and the processes that it starts, together.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var out parsed
	if err := cmd.Run(); err != nil {
		return out, err
	}
	if kept.over {
		return out, errTooLarge
	}
	if err := json.Unmarshal(kept.buf.Bytes(), &out); err != nil {
		return out, fmt.Errorf("decode its output: %w", err)
	}
	return out, nil
}

// flowArgs are the arguments of the first run with other rules. The list of
// skipped files, which --verbose gives, is known. The limit of memory is for
// each file, and there are as many at once as --jobs; between files it is for
// the whole analysis, which runs alone.
func flowArgs(args []string, cfg Config, between, traces bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--verbose":
		case "--config":
			if between {
				out = append(out, "--enable-interfile")
			}
			if traces {
				out = append(out, "--dataflow-traces")
			}
			out = append(out, "--config", cfg.FlowRules)
			i++
		case "--max-memory":
			value := args[i+1]
			if between {
				value = strconv.Itoa(cfg.FlowMemory)
			}
			out = append(out, "--max-memory", value)
			i++
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// memoryEvents is where the container says how it goes with its memory.
var memoryEvents = "/sys/fs/cgroup/memory.events"

// outOfMemory says how many processes of the container were killed for lack
// of memory.
func outOfMemory() (int, error) {
	b, err := os.ReadFile(memoryEvents)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		if n, ok := strings.CutPrefix(line, "oom_kill "); ok {
			return strconv.Atoi(strings.TrimSpace(n))
		}
	}
	return 0, errors.New("no count of killed processes")
}

func encodeFlows(f Flows) ([]byte, error) {
	var out bytes.Buffer
	out.Write(flowsPrefix)
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return append(bytes.TrimSuffix(out.Bytes(), []byte("\n")), '}'), nil
}
