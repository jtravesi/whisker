package db_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
)

func TestMigrationsUpDownUp(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	m, err := db.NewMigrator(pool)
	if err != nil {
		t.Fatalf("NewMigrator: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	if err := m.Up(ctx, logger); err != nil {
		t.Fatalf("first Up: %v", err)
	}
	latest, err := m.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if latest < 1 {
		t.Fatalf("version after Up = %d, want >= 1", latest)
	}

	if err := m.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if v, err := m.Version(ctx); err != nil || v != 0 {
		t.Fatalf("version after Reset = %d (err %v), want 0", v, err)
	}

	if err := m.Up(ctx, logger); err != nil {
		t.Fatalf("second Up: %v", err)
	}
	if v, err := m.Version(ctx); err != nil || v != latest {
		t.Fatalf("version after second Up = %d (err %v), want %d", v, err, latest)
	}

	var jit string
	if err := pool.QueryRow(ctx, `SHOW jit`).Scan(&jit); err != nil || jit != "off" {
		t.Errorf("jit = %q, %v", jit, err)
	}

	// Up is idempotent.
	if err := m.Up(ctx, logger); err != nil {
		t.Fatalf("third Up: %v", err)
	}
}

func TestPingQuery(t *testing.T) {
	pool := dbtest.New(t)
	got, err := sqlc.New(pool).Ping(context.Background())
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if got != 1 {
		t.Fatalf("Ping = %d, want 1", got)
	}
}

func TestConnectErrorDoesNotLeakPassword(t *testing.T) {
	const password = "leak-check-password"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Unparseable port: the pgx parser error would echo the URL.
	_, err := db.Connect(ctx, "postgres://user:"+password+"@host:notaport/db")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatalf("error exposes the password: %v", err)
	}
}
