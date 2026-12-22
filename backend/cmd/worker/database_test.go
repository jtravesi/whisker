package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/docker"
)

func TestPublishDatabase(t *testing.T) {
	q := sqlc.New(dbtest.NewMigrated(t))
	dir := t.TempDir()
	none := func(what, dir string) {
		t.Helper()
		if err := publishDatabase(t.Context(), q, dir); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if _, err := q.GetVulnerabilityDB(t.Context()); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	none("empty volume", dir)

	at := time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)
	name, _ := docker.TrivyDBVersion(at)
	version := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(version, "db"), 0o750); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{
		"trivy.db":      "x",
		"metadata.json": `{"Version":2,"UpdatedAt":"2026-12-19T06:00:00Z","NextUpdate":"2026-12-20T06:00:00Z","DownloadedAt":"2026-12-19T07:00:00Z"}`,
	} {
		if err := os.WriteFile(filepath.Join(version, "db", file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := publishDatabase(t.Context(), q, dir); err != nil {
			t.Fatal(err)
		}
		if got, err := q.GetVulnerabilityDB(t.Context()); err != nil || !got.Equal(at) {
			t.Fatalf("got %v, %v", got, err)
		}
	}
	none("no volume", filepath.Join(dir, "missing"))
}
