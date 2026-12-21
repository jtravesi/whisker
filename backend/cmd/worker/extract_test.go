package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jtravesi/whisker/backend/internal/extraction"
)

func writeZip(t *testing.T, names ...string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("content of " + n))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "upload")
	if err := os.WriteFile(p, buf.Bytes(), 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

func runExtract(t *testing.T, env map[string]string, args ...string) (int, extraction.Output, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := extractCommand(context.Background(), args, func(k string) string { return env[k] }, &stdout, &stderr)
	var res extraction.Output
	if code == 0 {
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("stdout is not one JSON result: %q", stdout.String())
		}
	}
	return code, res, stderr.String()
}

func TestExtractCommand(t *testing.T) {
	dest := t.TempDir()
	code, res, _ := runExtract(t, nil, "--archive", writeZip(t, "src/main.go", "README.md"), "--dest", dest)
	if code != 0 || res.Status != "ready" || res.Result == nil || res.Result.Files != 2 {
		t.Fatalf("code %d, result %+v", code, res)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "src/main.go")); err != nil || string(b) != "content of src/main.go" {
		t.Errorf("extracted file: %q, %v", b, err)
	}
}

func TestExtractCommandRejects(t *testing.T) {
	cases := map[string]struct {
		archive string
		env     map[string]string
		reason  string
	}{
		"zip slip":       {writeZip(t, "../../etc/cron.d/x"), nil, "unsafe_paths"},
		"too many files": {writeZip(t, "a", "b", "c"), map[string]string{"UPLOAD_MAX_FILES": "2"}, "too_many_files"},
		"not an archive": {func() string {
			p := filepath.Join(t.TempDir(), "upload")
			_ = os.WriteFile(p, []byte("#!/bin/sh\necho hi\n"), 0o400)
			return p
		}(), nil, "unsupported"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			code, res, stderr := runExtract(t, c.env, "--archive", c.archive, "--dest", dest)
			if code != 0 || res.Status != "rejected" || string(res.Reason) != c.reason || res.Result != nil {
				t.Fatalf("code %d, result %+v", code, res)
			}
			if entries, _ := os.ReadDir(dest); len(entries) != 0 {
				t.Errorf("rejected archive left files: %v", entries)
			}
			// Details go to stderr, never to the result users see.
			if !strings.Contains(stderr, "archive rejected") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestExtractCommandFailures(t *testing.T) {
	archive := writeZip(t, "a")
	if code, _, _ := runExtract(t, nil, "--archive", archive); code != 2 {
		t.Errorf("missing --dest: exit %d, want 2", code)
	}
	if code, _, _ := runExtract(t, map[string]string{"UPLOAD_MAX_FILES": "0"}, "--archive", archive, "--dest", t.TempDir()); code != 2 {
		t.Errorf("bad limits: exit %d, want 2", code)
	}
	if code, _, _ := runExtract(t, nil, "--archive", archive, "--dest", filepath.Join(t.TempDir(), "missing")); code != 1 {
		t.Errorf("missing destination: exit %d, want 1", code)
	}
	if code, _, _ := runExtract(t, nil, "--archive", filepath.Join(t.TempDir(), "missing"), "--dest", t.TempDir()); code != 1 {
		t.Errorf("missing archive: exit %d, want 1", code)
	}
}
