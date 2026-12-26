package codelines

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/opengrep/routes"
)

// maxFile is the largest file that lines are read from. Opengrep skips
// smaller ones already, unless it is configured otherwise.
const maxFile = 8 << 20

// Config is what Run needs.
type Config struct {
	// Tool is the path of Opengrep, and Root the folder of the code.
	Tool, Root string
	// MaxOutput is the most bytes a job may write. The lines around the
	// results only use what Opengrep leaves.
	MaxOutput int
	// MaxKept is the largest output of Opengrep that is kept, in memory, to
	// add the lines. A larger one goes without them.
	MaxKept int
	// Deadline is when all has to be ready: past the time limit of the job,
	// the results would be lost.
	Deadline time.Time
	// FlowRules is the folder of the rules that follow values, which run
	// apart from the others. Empty: there are none.
	FlowRules string
	// FlowMemory is what they may use, in MiB, when they go between files. It
	// is also for the routes, after them.
	FlowMemory int
}

// maxTime is the most time to spend on reading the code of the results.
const maxTime = 30 * time.Second

// routesTime is the most time to spend on the routes.
const routesTime = 20 * time.Second

// Run runs Opengrep with args and passes its output on as it comes. Then it
// adds what the rules that follow values find, the lines around all the
// results, and the routes of the code. It returns the exit code of the first run. An error means that it
// did not run: what goes wrong with the rest is only logged, and the output
// says whether those rules are missing.
func Run(ctx context.Context, cfg Config, args []string, stdout, stderr io.Writer, log *slog.Logger) (int, error) {
	kept := &keeper{limit: min(cfg.MaxOutput, cfg.MaxKept)}
	cmd := exec.CommandContext(ctx, cfg.Tool, args...) //nolint:gosec // the image's program, with the worker's arguments
	cmd.Stdout, cmd.Stderr = io.MultiWriter(stdout, kept), stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return 1, err
		}
		if st, ok := exit.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			return 128 + int(st.Signal()), nil // as a shell says it
		}
		return exit.ExitCode(), nil
	}
	if kept.over {
		log.Warn("no lines around the results: the output is too large")
		return 0, nil
	}
	var out parsed
	if err := json.Unmarshal(kept.buf.Bytes(), &out); err != nil {
		log.Warn("no lines around the results", "error", fmt.Errorf("decode opengrep output: %w", err))
		return 0, nil
	}
	left := cfg.MaxOutput - kept.buf.Len()
	kept.buf = bytes.Buffer{}
	if cfg.FlowRules != "" {
		killed, memErr := outOfMemory()
		if killed > 0 {
			return 128 + int(syscall.SIGKILL), nil // part of the first run is missing
		}
		f, err := flows(ctx, cfg, args, out, stderr)
		if err != nil {
			log.Warn("the rules that follow values did not finish", "error", err)
		}
		f.FirstInMemory = memErr == nil
		if missing, err := addFlows(cfg, f.Results, soon(cfg, maxTime/2)); err != nil {
			log.Warn("no paths of the values", "error", err)
		} else if missing > 0 {
			log.Warn("results without the path of the value", "count", missing)
		}
		n, err := writeFlows(f, left, stdout)
		if err != nil {
			return 1, err
		}
		if n > 0 {
			left -= n
			out.Results = append(out.Results, f.Results...)
		}
	}
	n, missing, err := add(cfg, out.Results, left, stdout)
	if err != nil {
		log.Warn("no lines around the results", "error", err)
	} else if missing > 0 {
		log.Warn("results without the lines around them", "count", missing)
	}
	if err := addRoutes(cfg, out.Paths.Scanned, left-n, stdout); err != nil {
		log.Warn("no routes of the code", "error", err)
	}
	return 0, nil
}

// addRoutes writes the line with the routes of the code in at most left bytes.
// Without files that can have any, there is none.
func addRoutes(cfg Config, scanned []string, left int, stdout io.Writer) error {
	base := filepath.Clean(cfg.Root) + "/"
	var files []string
	for _, p := range scanned {
		if rel, ok := strings.CutPrefix(p, base); ok && HasFlows(p) {
			files = append(files, rel)
		}
	}
	if len(files) == 0 {
		return nil
	}
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// What it has left behind can go, before it needs more.
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(int64(cfg.FlowMemory) << 20))
	found := routes.Find(files, func(p string) ([]byte, error) {
		f, err := open(root, cfg.Root, base+p)
		if err != nil {
			return nil, err
		}
		return f.data, nil
	}, soon(cfg, routesTime), cfg.FlowMemory<<20)
	line, err := found.Encode(left - 1)
	if err != nil {
		return err
	}
	if line == nil {
		return errors.New("no room left in the output")
	}
	_, err = stdout.Write(append([]byte("\n"), line...))
	return err
}

// soon is when to stop reading the code, in at most some time.
func soon(cfg Config, limit time.Duration) time.Time {
	until := time.Now().Add(limit)
	if cfg.Deadline.Before(until) {
		return cfg.Deadline
	}
	return until
}

// keeper keeps what is written to it, up to a limit.
type keeper struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (k *keeper) Write(p []byte) (int, error) {
	if k.over || k.buf.Len()+len(p) > k.limit {
		k.over, k.buf = true, bytes.Buffer{}
		return len(p), nil
	}
	return k.buf.Write(p)
}

// writeFlows writes the line of the rules that follow values in at most left
// bytes, and returns how many it took. Without the line, they are missing.
func writeFlows(f Flows, left int, stdout io.Writer) (int, error) {
	line, err := encodeFlows(f)
	if err != nil {
		return 0, err
	}
	if len(line)+1 > left {
		// The results matter more than their paths.
		f.Results = slices.Clone(f.Results)
		for i := range f.Results {
			f.Results[i].Flow = nil
		}
		if line, err = encodeFlows(f); err != nil || len(line)+1 > left {
			return 0, err
		}
	}
	if _, err := stdout.Write(append([]byte("\n"), line...)); err != nil {
		return 0, err
	}
	return len(line) + 1, nil
}

// add writes the line with the code around the results in at most left bytes.
// It returns how many it took, and how many results are not in it.
func add(cfg Config, results []Result, left int, stdout io.Writer) (n, missing int, err error) {
	// With the line break that ends the one before.
	had := left
	left -= 1 + len(prefix) + len(suffix)
	if len(results) == 0 || left <= 0 {
		return 0, len(results), nil
	}
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = root.Close() }()

	// By file, to read each one once.
	var files []string
	byFile := map[string][]int{}
	for i, r := range results {
		if byFile[r.Path] == nil {
			files = append(files, r.Path)
		}
		byFile[r.Path] = append(byFile[r.Path], i)
	}
	w := bufio.NewWriter(stdout)
	_ = w.WriteByte('\n') // a bufio.Writer keeps its first error for Flush
	_, _ = w.Write(prefix)
	written := 0
	until := soon(cfg, maxTime)
	for _, path := range files {
		if time.Now().After(until) {
			break // the rest are counted as missing
		}
		f, err := open(root, cfg.Root, path)
		if err != nil {
			continue // counted as missing
		}
		for _, i := range byFile[path] {
			r := results[i]
			if r.Start.Line < 1 || r.End.Line < r.Start.Line || r.End.Line > int64(len(f.starts)) {
				continue
			}
			start, end := int(r.Start.Line), int(r.End.Line)
			b, err := encode(Around{
				Result: i, Before: f.lines(start-Lines, start-1), After: f.lines(end+1, end+Lines),
			})
			if err != nil {
				return 0, 0, err // not reached: it is only text
			}
			if len(b)+1 > left {
				continue
			}
			if written > 0 {
				_ = w.WriteByte(',')
			}
			_, _ = w.Write(b)
			left -= len(b) + 1
			written++
		}
	}
	_, _ = w.WriteString(suffix)
	return had - left, len(results) - written, w.Flush()
}

func encode(a Around) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // six bytes instead of one, in code full of them
	err := enc.Encode(a)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// file is a file of the code and where each of its lines starts.
type file struct {
	data   []byte
	starts []int32
}

// open reads a file of the scanned code. root keeps links from leading out of
// it, and only regular files are opened.
func open(root *os.Root, dir, path string) (*file, error) {
	rel, ok := strings.CutPrefix(path, filepath.Clean(dir)+"/")
	if !ok {
		return nil, errors.New("outside the code")
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return nil, errors.New("not a regular file, or too large")
	}
	in, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.Close() }()
	data, err := io.ReadAll(io.LimitReader(in, maxFile))
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("not text")
	}
	return newFile(data), nil
}

func newFile(data []byte) *file {
	f := &file{data: data}
	for at := 0; at < len(data); {
		f.starts = append(f.starts, int32(at)) //nolint:gosec // bounded by maxFile
		n := bytes.IndexByte(data[at:], '\n')
		if n < 0 {
			break
		}
		at += n + 1
	}
	return f
}

// lines returns the lines from first to last that exist, counted from 1.
func (f *file) lines(first, last int) string {
	var b strings.Builder
	for n := max(first, 1); n <= min(last, len(f.starts)); n++ {
		end := len(f.data)
		if n < len(f.starts) {
			end = int(f.starts[n])
		}
		line := bytes.TrimSuffix(bytes.TrimSuffix(f.data[f.starts[n-1]:end], []byte("\n")), []byte("\r"))
		// Of a longer line, only as much as cut needs to see that it is.
		b.WriteString(Cut(string(line[:min(len(line), MaxLine+1)])))
		b.WriteByte('\n')
	}
	return b.String()
}
