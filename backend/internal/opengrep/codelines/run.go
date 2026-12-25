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
	"strings"
	"syscall"
	"time"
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
	// Deadline is when the lines have to be ready: past the time limit of
	// the job, the results would be lost.
	Deadline time.Time
}

// maxTime is the most time to spend on the lines.
const maxTime = 30 * time.Second

// Run runs Opengrep with args, passes its output on as it comes and adds the
// lines around its results. It returns Opengrep's exit code. An error means
// that it did not run: what goes wrong with the lines is only logged.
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
	missing, err := add(cfg, kept.buf.Bytes(), stdout)
	if err != nil {
		log.Warn("no lines around the results", "error", err)
	} else if missing > 0 {
		log.Warn("results without the lines around them", "count", missing)
	}
	return 0, nil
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

type result struct {
	Path  string `json:"path"`
	Start struct {
		Line int `json:"line"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
	} `json:"end"`
}

// add writes the line with the code around the results of Opengrep's output,
// and returns how many are not in it.
func add(cfg Config, tool []byte, stdout io.Writer) (int, error) {
	var out struct {
		Results []result `json:"results"`
	}
	if err := json.Unmarshal(tool, &out); err != nil {
		return 0, fmt.Errorf("decode opengrep output: %w", err)
	}
	// With the line break that ends Opengrep's own.
	left := cfg.MaxOutput - len(tool) - 1 - len(prefix) - len(suffix)
	if len(out.Results) == 0 || left <= 0 {
		return len(out.Results), nil
	}
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()

	// By file, to read each one once.
	var files []string
	byFile := map[string][]int{}
	for i, r := range out.Results {
		if byFile[r.Path] == nil {
			files = append(files, r.Path)
		}
		byFile[r.Path] = append(byFile[r.Path], i)
	}
	w := bufio.NewWriter(stdout)
	_ = w.WriteByte('\n') // a bufio.Writer keeps its first error for Flush
	_, _ = w.Write(prefix)
	written := 0
	until := time.Now().Add(maxTime)
	if cfg.Deadline.Before(until) {
		until = cfg.Deadline
	}
	for _, path := range files {
		if time.Now().After(until) {
			break // the rest are counted as missing
		}
		f, err := open(root, cfg.Root, path)
		if err != nil {
			continue // counted as missing
		}
		for _, i := range byFile[path] {
			r := out.Results[i]
			if r.Start.Line < 1 || r.End.Line < r.Start.Line || r.End.Line > len(f.starts) {
				continue
			}
			b, err := encode(Around{
				Result: i, Before: f.lines(r.Start.Line-Lines, r.Start.Line-1), After: f.lines(r.End.Line+1, r.End.Line+Lines),
			})
			if err != nil {
				return 0, err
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
	return len(out.Results) - written, w.Flush()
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
	f := &file{data: data}
	for at := 0; at < len(data); {
		f.starts = append(f.starts, int32(at)) //nolint:gosec // bounded by maxFile
		n := bytes.IndexByte(data[at:], '\n')
		if n < 0 {
			break
		}
		at += n + 1
	}
	return f, nil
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
		b.WriteString(cut(string(line[:min(len(line), MaxLine+1)])))
		b.WriteByte('\n')
	}
	return b.String()
}
