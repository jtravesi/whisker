package trivydb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var start = time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

// fake is a download whose published database and failure can be changed.
type fake struct {
	published time.Time
	err       error
	corrupt   func(t *testing.T, dir string)
	calls     int
}

type world struct {
	*Updater
	dir string
	now time.Time
	src *fake
}

func writeDB(t *testing.T, dir string, published, downloaded time.Time) {
	t.Helper()
	db := filepath.Join(dir, "db")
	if err := os.MkdirAll(db, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"Version":2,"UpdatedAt":%q,"NextUpdate":%q,"DownloadedAt":%q}`,
		published.Format(time.RFC3339Nano), published.Add(24*time.Hour).Format(time.RFC3339Nano), downloaded.Format(time.RFC3339Nano))
	for name, content := range map[string]string{"metadata.json": meta, "trivy.db": "data"} {
		if err := os.WriteFile(filepath.Join(db, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{dir: t.TempDir(), now: start, src: &fake{published: start.Add(-time.Hour)}}
	w.Updater = NewUpdater(w.dir, 6*time.Hour, func(_ context.Context, dir, tmp string) error {
		w.src.calls++
		if _, err := os.Stat(tmp); err != nil {
			t.Errorf("no temporary directory: %v", err)
		}
		if w.src.err != nil {
			// A download cut short leaves files behind.
			_ = os.WriteFile(filepath.Join(dir, "partial"), []byte("x"), 0o600)
			return w.src.err
		}
		writeDB(t, dir, w.src.published, w.now)
		if w.src.corrupt != nil {
			w.src.corrupt(t, dir)
		}
		return nil
	}, slog.New(slog.DiscardHandler))
	w.free = func(string) (uint64, error) { return 100 << 30, nil }
	w.Updater.now = func() time.Time { return w.now }
	return w
}

func (w *world) entries(t *testing.T) []string {
	t.Helper()
	es, err := os.ReadDir(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if e.Name() == lockFile {
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

func name(published time.Time) string { return fmt.Sprintf("db-%d", published.Unix()) }

func TestFirstDownload(t *testing.T) {
	w := newWorld(t)
	if _, err := Current(w.dir); !errors.Is(err, ErrNone) {
		t.Fatalf("empty volume: %v", err)
	}
	w.step(t.Context())
	v, err := Current(w.dir)
	if err != nil || v.Name != name(w.src.published) || !v.UpdatedAt.Equal(w.src.published) || !v.DownloadedAt.Equal(start) {
		t.Fatalf("got %+v, %v", v, err)
	}
	if got := w.entries(t); !slices.Equal(got, []string{v.Name}) {
		t.Fatalf("left behind: %v", got)
	}
	// Jobs read it as another user.
	for p, want := range map[string]os.FileMode{"": 0o755, "db": 0o755, "db/trivy.db": 0o644, "db/metadata.json": 0o644} {
		info, err := os.Stat(filepath.Join(w.dir, v.Name, p))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%q: mode %v, %v", p, info.Mode(), err)
		}
	}
}

func TestReplacedAfterGrace(t *testing.T) {
	w := newWorld(t)
	first := w.src.published
	w.step(t.Context())

	// Not due by the publisher's own date: nothing is downloaded.
	w.now = start.Add(7 * time.Hour)
	w.step(t.Context())
	if w.src.calls != 1 {
		t.Fatalf("downloaded %d times", w.src.calls)
	}

	w.now = start.Add(24 * time.Hour)
	w.src.published = w.now.Add(-time.Hour)
	w.step(t.Context())
	if got := w.entries(t); !slices.Equal(got, []string{name(first), name(w.src.published)}) {
		t.Fatalf("the replaced version must stay for a while: %v", got)
	}
	if v, err := Current(w.dir); err != nil || v.Name != name(w.src.published) {
		t.Fatalf("current %+v, %v", v, err)
	}
	w.now = w.now.Add(oldVersionGrace)
	w.step(t.Context())
	if got := w.entries(t); !slices.Equal(got, []string{name(w.src.published)}) {
		t.Fatalf("old version not removed: %v", got)
	}
}

func TestSameOrOlderPublicationKept(t *testing.T) {
	w := newWorld(t)
	w.step(t.Context())
	want := w.entries(t)
	for _, published := range []time.Time{w.src.published, w.src.published.Add(-48 * time.Hour)} {
		w.now = w.now.Add(30 * time.Hour)
		w.src.published = published
		calls := w.src.calls
		w.step(t.Context())
		if w.src.calls != calls+1 {
			t.Fatal("did not look for a new one")
		}
		if got := w.entries(t); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestFailureKeepsCurrentAndBacksOff(t *testing.T) {
	w := newWorld(t)
	w.step(t.Context())
	want := w.entries(t)
	w.now = start.Add(24 * time.Hour)
	w.src.err = errors.New("connection reset")
	w.step(t.Context())
	if got := w.entries(t); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Retried after 1, 2, 4... minutes, never more than an hour apart.
	wait := minBackoff
	for range 8 {
		calls := w.src.calls
		w.now = w.now.Add(wait - time.Second)
		w.step(t.Context())
		if w.src.calls != calls {
			t.Fatalf("retried before %v", wait)
		}
		w.now = w.now.Add(time.Second)
		w.step(t.Context())
		if w.src.calls != calls+1 {
			t.Fatalf("not retried after %v", wait)
		}
		wait = min(2*wait, maxBackoff)
	}
	w.src.err = nil
	w.src.published = w.now.Add(-time.Hour)
	w.now = w.now.Add(maxBackoff)
	w.step(t.Context())
	if v, err := Current(w.dir); err != nil || v.Name != name(w.src.published) || w.backoff != 0 {
		t.Fatalf("not recovered: %+v, %v", v, err)
	}
}

func TestBadDownloadsRefused(t *testing.T) {
	meta := func(s string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "db", "metadata.json"), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(file string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			p := filepath.Join(dir, "db", file)
			if err := errors.Join(os.Remove(p), os.Symlink("/etc/passwd", p)); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := map[string]func(*testing.T, string){
		"not json":       meta("<html>"),
		"empty metadata": meta(""),
		"huge metadata":  meta(`{"Version":2}` + strings.Repeat(" ", maxMetadata)),
		"other schema":   meta(`{"Version":3,"UpdatedAt":"2027-01-10T11:00:00Z"}`),
		"no date":        meta(`{"Version":2}`),
		"far future":     meta(`{"Version":2,"UpdatedAt":"2200-01-01T00:00:00Z"}`),
		"linked data":    link("trivy.db"),
		"linked dates":   link("metadata.json"),
		"no data": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "db", "trivy.db")); err != nil {
				t.Fatal(err)
			}
		},
		"extra link": func(t *testing.T, dir string) {
			if err := os.Symlink("/etc", filepath.Join(dir, "etc")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, corrupt := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.src.corrupt = corrupt
			w.step(t.Context())
			if got := w.entries(t); len(got) != 0 {
				t.Fatalf("published or left behind: %v", got)
			}
			if w.backoff == 0 {
				t.Fatal("not counted as a failure")
			}
		})
	}
}

func TestLeftoversOfAStoppedUpdaterRemoved(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(filepath.Join(w.dir, workDir, "cache", "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Current(w.dir); !errors.Is(err, ErrNone) {
		t.Fatalf("a download in progress is not a version: %v", err)
	}
	w.step(t.Context())
	if got := w.entries(t); !slices.Equal(got, []string{name(w.src.published)}) {
		t.Fatalf("got %v", got)
	}
}

func TestOneUpdaterAtATime(t *testing.T) {
	w := newWorld(t)
	unlock, err := lock(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(w.dir, workDir)
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	w.step(t.Context())
	if _, err := os.Stat(work); err != nil || w.src.calls != 0 {
		t.Fatalf("touched another updater's download: %v, %d downloads", err, w.src.calls)
	}
	unlock()
	w.step(t.Context())
	if _, err := Current(w.dir); err != nil {
		t.Fatalf("not updated once free: %v", err)
	}
}

func TestLowDisk(t *testing.T) {
	w := newWorld(t)
	w.free = func(string) (uint64, error) { return minFree - 1, nil }
	if err := w.update(t.Context()); !errors.Is(err, errDiskFull) || w.src.calls != 0 {
		t.Fatalf("started without space: %v, %d downloads", err, w.src.calls)
	}
	// Space runs out during the download.
	var checks atomic.Int32
	w.watch = time.Millisecond
	w.free = func(string) (uint64, error) {
		if checks.Add(1) == 1 {
			return minFree, nil
		}
		return reserve - 1, nil
	}
	w.download = func(ctx context.Context, _, _ string) error { <-ctx.Done(); return ctx.Err() }
	if err := w.update(t.Context()); !errors.Is(err, errDiskFull) {
		t.Fatalf("got %v", err)
	}
	if got := w.entries(t); len(got) != 0 {
		t.Fatalf("left behind: %v", got)
	}
	if n, err := freeBytes(w.dir); err != nil || n == 0 {
		t.Fatalf("free space %d, %v", n, err)
	}
}

// script writes an executable that stands in for trivy.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil { //nolint:gosec // test executable
		t.Fatal(err)
	}
	return p
}

func TestTrivyDownload(t *testing.T) {
	t.Setenv("POSTGRES_PASSWORD", "not-for-trivy")
	dir, tmp := t.TempDir(), t.TempDir()
	bin := script(t, `echo "$@" > "$TMPDIR/args"; echo "[$POSTGRES_PASSWORD]" > "$TMPDIR/env"`)
	if err := TrivyDownload(bin, []string{"mirror.example/db:2", "-x"})(t.Context(), dir, tmp); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(filepath.Join(tmp, "args"))
	for _, want := range []string{"--download-db-only", "--cache-dir=" + dir, "--db-repository=mirror.example/db:2", "--db-repository=-x"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("missing %s in %s", want, args)
		}
	}
	if env, _ := os.ReadFile(filepath.Join(tmp, "env")); strings.TrimSpace(string(env)) != "[]" {
		t.Errorf("environment passed on: %s", env)
	}
}

func TestTrivyDownloadFails(t *testing.T) {
	bin := script(t, `head -c 9000 /dev/zero | tr '\0' x >&2; echo "manifest unknown" >&2; exit 1`)
	err := TrivyDownload(bin, nil)(t.Context(), t.TempDir(), t.TempDir())
	if err == nil || !strings.HasSuffix(err.Error(), "manifest unknown") || len(err.Error()) > maxDiag+100 {
		t.Fatalf("got %d bytes: %v", len(fmt.Sprint(err)), err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := TrivyDownload(script(t, "exec sleep 30"), nil)(ctx, t.TempDir(), t.TempDir()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}
