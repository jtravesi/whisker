package trivydb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

const (
	// workDir holds a download in progress. Not a version name.
	workDir = "work"
	// tick is how often the updater looks at the volume.
	tick = time.Minute
	// oldVersionGrace keeps a replaced version for jobs about to open it.
	// One already open stays readable after it is removed.
	oldVersionGrace = 10 * time.Minute
	// Back-off after a failed download.
	minBackoff = time.Minute
	maxBackoff = time.Hour
	// downloadTimeout bounds one download.
	downloadTimeout = 30 * time.Minute
	// maxDiag is how much of Trivy's log a failure keeps.
	maxDiag = 2 << 10
)

// Download fetches the latest database into cache directory dir, using tmp
// for temporary files.
type Download func(ctx context.Context, dir, tmp string) error

// Updater keeps the newest database on the volume.
type Updater struct {
	dir      string
	interval time.Duration
	download Download
	logger   *slog.Logger
	now      func() time.Time

	next    time.Time
	backoff time.Duration
}

// NewUpdater returns an updater for the volume mounted at dir that looks
// for a new database every interval.
func NewUpdater(dir string, interval time.Duration, download Download, logger *slog.Logger) *Updater {
	return &Updater{dir: dir, interval: interval, download: download, logger: logger, now: time.Now}
}

// Run updates the database now and then as needed until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		u.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step removes replaced versions and, when it is time, looks for a new one.
func (u *Updater) step(ctx context.Context) {
	if err := u.clean(); err != nil {
		u.logger.Error("remove old vulnerability databases", "error", err)
	}
	if u.now().Before(u.next) {
		return
	}
	err := u.update(ctx)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		u.backoff = min(max(2*u.backoff, minBackoff), maxBackoff)
		u.next = u.now().Add(u.backoff)
		u.logger.Error("update the vulnerability database; the current one is kept", "error", err, "retry_in", u.backoff.String())
	default:
		u.backoff = 0
		u.next = u.now().Add(u.interval)
	}
}

// update downloads the database if a newer one is due.
func (u *Updater) update(ctx context.Context) error {
	cur, err := Current(u.dir)
	if err != nil && !errors.Is(err, ErrNone) {
		return err
	}
	// Trivy's metadata says when to expect the next one: do not download
	// the same database again before that.
	if err == nil && u.now().Before(cur.NextUpdate) && cur.NextUpdate.Before(u.now().Add(7*24*time.Hour)) {
		return nil
	}
	work := filepath.Join(u.dir, workDir)
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	cache, tmp := filepath.Join(work, "cache"), filepath.Join(work, "tmp")
	for _, d := range []string{cache, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // scan jobs read it with another user
			return err
		}
	}
	u.logger.Info("downloading the vulnerability database")
	dctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	if err := u.download(dctx, cache, tmp); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	return u.publish(cache, cur)
}

// publish checks the database in cache and moves it into place.
func (u *Updater) publish(cache string, cur Version) error {
	v, err := read(cache)
	if err != nil {
		return fmt.Errorf("downloaded database: %w", err)
	}
	name, ok := docker.TrivyDBVersion(v.UpdatedAt)
	if !ok || v.UpdatedAt.After(u.now().Add(maxClockSkew)) {
		return errors.New("downloaded database: publication date out of range")
	}
	if cur.Name != "" && name <= cur.Name {
		u.logger.Info("no newer vulnerability database published", "updated_at", cur.UpdatedAt)
		return nil
	}
	if err := makeReadable(cache); err != nil {
		return err
	}
	if err := syncTree(cache); err != nil {
		return err
	}
	dst := filepath.Join(u.dir, name)
	// Only a version with unreadable metadata can be there: Current would
	// have returned a good one.
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.Rename(cache, dst); err != nil {
		return err
	}
	if err := syncPath(u.dir); err != nil {
		return err
	}
	u.logger.Info("vulnerability database updated", "version", name, "updated_at", v.UpdatedAt)
	return nil
}

// makeReadable lets the scan jobs' user read the database whatever the
// modes the download left.
func makeReadable(cache string) error {
	return errors.Join(
		os.Chmod(cache, 0o755),                                       //nolint:gosec // public data, read by jobs
		os.Chmod(filepath.Join(cache, "db"), 0o755),                  //nolint:gosec // as above
		os.Chmod(filepath.Join(cache, "db", "trivy.db"), 0o644),      //nolint:gosec // as above
		os.Chmod(filepath.Join(cache, "db", "metadata.json"), 0o644), //nolint:gosec // as above
	)
}

// clean removes the versions older than the current one, once the current
// one has been in place for oldVersionGrace.
func (u *Updater) clean() error {
	cur, err := Current(u.dir)
	if errors.Is(err, ErrNone) {
		return nil
	}
	if err != nil {
		return err
	}
	if u.now().Before(cur.DownloadedAt.Add(oldVersionGrace)) {
		return nil
	}
	names, err := versionNames(u.dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if name < cur.Name {
			errs = append(errs, os.RemoveAll(filepath.Join(u.dir, name)))
		}
	}
	return errors.Join(errs...)
}

// TrivyDownload downloads with the trivy binary at bin, from repositories
// (Trivy's defaults when empty). It gets no environment but its own.
func TrivyDownload(bin string, repositories []string) Download {
	return func(ctx context.Context, dir, tmp string) error {
		args := []string{"image", "--download-db-only", "--no-progress", "--skip-version-check", "--disable-telemetry",
			"--config=", "--cache-dir=" + dir}
		for _, r := range repositories {
			args = append(args, "--db-repository="+r)
		}
		cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // fixed binary, operator settings
		cmd.Env = []string{"HOME=" + tmp, "TMPDIR=" + tmp}
		cmd.Dir = tmp
		cmd.WaitDelay = 10 * time.Second
		var diag tail
		cmd.Stdout, cmd.Stderr = &diag, &diag
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return fmt.Errorf("trivy: %w: %s", err, bytes.TrimSpace(diag.b))
		}
		return nil
	}
}

// tail keeps the last maxDiag bytes written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - maxDiag; n > 0 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}
