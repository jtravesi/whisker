package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// newTestDatabase creates an empty, uniquely named database on the server in
// TEST_DATABASE_URL (the ephemeral postgres started by `make check`) and drops
// it when the test ends.
func newTestDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Fatal("TEST_DATABASE_URL is not set: run the tests with `make check`")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect to test server: %v", err)
	}
	defer func() { _ = admin.Close(context.Background()) }()

	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "test_" + hex.EncodeToString(suffix)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	// Registered before connecting so the database is dropped even if
	// Connect fails. Cleanups run last-in first-out: the pool closes first.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Errorf("connect to drop test database: %v", err)
			return
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err := conn.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("drop test database: %v", err)
		}
	})

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := Connect(ctx, u.String())
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestMigrationsUpDownUp(t *testing.T) {
	pool := newTestDatabase(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	m, err := NewMigrator(pool)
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

	// Up is idempotent.
	if err := m.Up(ctx, logger); err != nil {
		t.Fatalf("third Up: %v", err)
	}
}

func TestPingQuery(t *testing.T) {
	pool := newTestDatabase(t)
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
	_, err := Connect(ctx, "postgres://user:"+password+"@host:notaport/db")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatalf("error exposes the password: %v", err)
	}
}
