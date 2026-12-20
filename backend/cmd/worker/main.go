// Command worker runs background jobs: for now, purging expired sessions.
// Scan pipelines and tool containers arrive with the tool job runner item
// of v0.1.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/logging"
)

const sessionPurgeInterval = time.Hour

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "worker", cfg.LogLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	logger.Info("worker ready", "db", cfg.DB)
	runEvery(ctx, sessionPurgeInterval, func(ctx context.Context) {
		purgeSessions(ctx, sqlc.New(pool), cfg.Session.IdleTimeout, logger)
	})
	logger.Info("shutting down")
}

// runEvery runs job now and then on every tick until ctx is cancelled.
func runEvery(ctx context.Context, every time.Duration, job func(context.Context)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		job(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func purgeSessions(ctx context.Context, q *sqlc.Queries, idle time.Duration, logger *slog.Logger) {
	n, err := auth.PurgeExpiredSessions(ctx, q, time.Now(), idle)
	if err != nil {
		if ctx.Err() == nil {
			logger.Error("purge expired sessions", "error", err)
		}
		return
	}
	if n > 0 {
		logger.Info("expired sessions purged", "count", n)
	}
}
