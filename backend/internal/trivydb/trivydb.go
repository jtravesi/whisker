// Package trivydb keeps Trivy's vulnerability database on a volume (F-005).
// The trivy-db service writes it; scan jobs mount one version read-only, so
// scans stay offline (SEC-11).
//
// Each version is a directory named after its publication time, laid out as
// a Trivy cache (db/trivy.db, db/metadata.json). A version is downloaded
// into a work directory, checked and renamed into place: a version that
// exists is complete, and it never changes afterwards.
package trivydb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

const (
	// schemaVersion is the database schema the pinned Trivy reads.
	schemaVersion = 2
	// maxMetadata bounds metadata.json, which is downloaded.
	maxMetadata = 64 << 10
	// maxClockSkew is how far in the future a publication time may be. A
	// database from the far future would never be replaced.
	maxClockSkew = 24 * time.Hour
)

// ErrNone: no complete database on the volume yet.
var ErrNone = errors.New("no vulnerability database yet")

// Version is one complete database.
type Version struct {
	// Name is its directory in the volume.
	Name string
	// UpdatedAt is when it was published, NextUpdate when its publisher
	// expects the next one, DownloadedAt when it was downloaded here.
	UpdatedAt, NextUpdate, DownloadedAt time.Time
}

type metadata struct {
	Version      int
	NextUpdate   time.Time
	UpdatedAt    time.Time
	DownloadedAt time.Time
}

// Current returns the newest complete version in dir, or ErrNone.
func Current(dir string) (Version, error) {
	names, err := versionNames(dir)
	if err != nil {
		return Version{}, err
	}
	// Newest first. One with unreadable metadata is passed over.
	for _, name := range slices.Backward(names) {
		if v, err := read(filepath.Join(dir, name)); err == nil {
			v.Name = name
			return v, nil
		}
	}
	return Version{}, ErrNone
}

// versionNames lists the version directories, oldest first.
func versionNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && docker.IsTrivyDBVersion(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names, nil // ReadDir sorts; the names have a fixed width
}

// read checks the database in cache directory dir and returns its dates.
func read(dir string) (Version, error) {
	for _, f := range []string{"metadata.json", "trivy.db"} {
		info, err := os.Lstat(filepath.Join(dir, "db", f))
		if err != nil {
			return Version{}, err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return Version{}, fmt.Errorf("%s is not a regular file with content", f)
		}
	}
	f, err := os.Open(filepath.Join(dir, "db", "metadata.json")) //nolint:gosec // inside our own volume
	if err != nil {
		return Version{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxMetadata+1))
	if err != nil {
		return Version{}, err
	}
	if len(b) > maxMetadata {
		return Version{}, errors.New("metadata.json is too large")
	}
	var m metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return Version{}, fmt.Errorf("metadata.json: %w", err)
	}
	if m.Version != schemaVersion {
		return Version{}, fmt.Errorf("database schema %d, want %d", m.Version, schemaVersion)
	}
	return Version{UpdatedAt: m.UpdatedAt, NextUpdate: m.NextUpdate, DownloadedAt: m.DownloadedAt}, nil
}

// syncTree flushes the files and directories under root to disk.
func syncTree(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("unexpected file %q in the database", d.Name())
		}
		return syncPath(p)
	})
}

func syncPath(p string) error {
	f, err := os.Open(p) //nolint:gosec // walks our own volume
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
