// Package extraction runs the first sandboxed job of every upload (F-003):
// it extracts the stored archive into a Docker volume of its own with
// `worker extract`, in a container with no network and no privileges
// (SEC-10, SEC-11, SEC-13), and records the outcome on the upload.
package extraction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/archive"
)

// Output statuses.
const (
	StatusReady    = "ready"
	StatusRejected = "rejected"
)

// Output is the one line `worker extract` prints on stdout. Reason is one
// of the user-facing rejection reasons; details go to stderr only.
type Output struct {
	Status string          `json:"status"`
	Reason archive.Reason  `json:"reason,omitempty"`
	Result *archive.Result `json:"result,omitempty"`
}

var knownReasons = map[archive.Reason]bool{
	archive.ReasonTooLarge:     true,
	archive.ReasonTooManyFiles: true,
	archive.ReasonUnsupported:  true,
	archive.ReasonUnsafePaths:  true,
}

// ParseOutput reads a job's stdout. The job handles untrusted archives, so
// its output is untrusted too (SEC-15): it must be exactly one well-formed
// JSON line whose numbers fit the limits the job was given.
func ParseOutput(stdout []byte, lim archive.Limits) (Output, error) {
	line, ok := bytes.CutSuffix(stdout, []byte("\n"))
	if !ok || bytes.ContainsAny(line, "\r\n") {
		return Output{}, errors.New("decode job result: not exactly one line")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var out Output
	if err := dec.Decode(&out); err != nil {
		return Output{}, fmt.Errorf("decode job result: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Output{}, errors.New("decode job result: trailing data")
	}
	switch out.Status {
	case StatusReady:
		r := out.Result
		if r == nil || out.Reason != "" {
			return Output{}, errors.New("job result: ready without a result")
		}
		maxEntries := lim.MaxEntries
		if r.Files < 0 || r.Files > maxEntries || r.Dirs < 0 || r.Dirs > maxEntries ||
			r.Bytes < 0 || r.Bytes > lim.MaxBytes ||
			r.Skipped.Symlinks < 0 || r.Skipped.Symlinks > maxEntries ||
			r.Skipped.Hardlinks < 0 || r.Skipped.Hardlinks > maxEntries ||
			r.Skipped.Special < 0 || r.Skipped.Special > maxEntries {
			return Output{}, errors.New("job result: counts out of range")
		}
		if r.Root != "" && !validRoot(r.Root) {
			return Output{}, errors.New("job result: bad top-level folder")
		}
	case StatusRejected:
		if out.Result != nil || !knownReasons[out.Reason] {
			return Output{}, errors.New("job result: invalid rejection")
		}
	default:
		return Output{}, errors.New("job result: unknown status")
	}
	return out, nil
}

// validRoot reports whether s can be the name of one folder.
func validRoot(s string) bool {
	return len(s) <= 255 && utf8.ValidString(s) && s != "." && s != ".." && !strings.Contains(s, "/") && !archive.UnsafeText(s)
}
