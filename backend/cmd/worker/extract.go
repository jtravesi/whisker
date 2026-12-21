package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/logging"
)

// extractResult is the one line `worker extract` prints on stdout. Reason
// is one of the user-facing rejection reasons; details go to stderr only.
type extractResult struct {
	Status string          `json:"status"` // "ready" or "rejected"
	Reason archive.Reason  `json:"reason,omitempty"`
	Result *archive.Result `json:"result,omitempty"`
}

// extractCommand extracts one archive into an empty directory (F-003).
// It runs inside the sandboxed extraction container: no network, read-only
// root filesystem, the archive mounted read-only and the destination as
// the only writable path. It needs only the UPLOAD_* limits.
//
// Exit codes: 0 when the archive was extracted or rejected (both are
// results, printed as JSON), 1 on an internal failure, 2 on bad usage.
func extractCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	logger := logging.New(stderr, "extract", slog.LevelInfo)
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)
	archivePath := fs.String("archive", "", "archive file to extract (read-only)")
	destPath := fs.String("dest", "", "empty directory to extract into")
	if err := fs.Parse(args); err != nil || *archivePath == "" || *destPath == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: worker extract --archive <file> --dest <dir>")
		return 2
	}
	lim, err := config.LoadUploads(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	res, err := extract(ctx, *archivePath, *destPath, archive.Limits{
		MaxBytes: lim.MaxExtractedBytes, MaxEntries: lim.MaxFiles,
		MaxPathBytes: lim.MaxPathBytes, MaxDepth: lim.MaxPathDepth,
	})
	out := extractResult{Status: "ready", Result: &res}
	var rej *archive.RejectError
	switch {
	case errors.As(err, &rej):
		logger.Warn("archive rejected", "reason", rej.Reason, "detail", rej.Detail)
		out = extractResult{Status: "rejected", Reason: rej.Reason}
	case err != nil:
		logger.Error("extraction failed", "error", err)
		return 1
	default:
		logger.Info("archive extracted", "files", res.Files, "bytes", res.Bytes, "skipped", res.Skipped)
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		logger.Error("write result", "error", err)
		return 1
	}
	return 0
}

func extract(ctx context.Context, archivePath, destPath string, lim archive.Limits) (archive.Result, error) {
	// The path comes from the job runner's command line, not from users.
	f, err := os.Open(archivePath) //nolint:gosec // trusted operator input
	if err != nil {
		return archive.Result{}, fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return archive.Result{}, fmt.Errorf("stat archive: %w", err)
	}
	if !info.Mode().IsRegular() {
		return archive.Result{}, errors.New("archive is not a regular file")
	}
	header := make([]byte, archive.HeaderLen)
	n, err := f.ReadAt(header, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return archive.Result{}, fmt.Errorf("read archive: %w", err)
	}
	format, ok := archive.Detect(header[:n])
	if !ok {
		return archive.Result{}, &archive.RejectError{Reason: archive.ReasonUnsupported, Detail: "unknown magic bytes"}
	}
	dest, err := os.OpenRoot(destPath)
	if err != nil {
		return archive.Result{}, fmt.Errorf("open destination: %w", err)
	}
	defer func() { _ = dest.Close() }()
	return archive.Extract(ctx, f, info.Size(), format, dest, lim)
}
