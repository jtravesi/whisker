// Command worker runs background jobs: purging expired sessions, deleting
// unused code uploads and sweeping the upload storage. Scan pipelines and
// tool containers arrive with the tool job runner item of v0.1.
//
// `worker extract` is a one-shot command instead: it extracts one uploaded
// archive and is meant to run inside a sandboxed container (F-003).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/uploads"
)

const (
	sessionPurgeInterval = time.Hour
	uploadPurgeInterval  = time.Hour
	storageSweepInterval = 10 * time.Minute
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if len(os.Args) > 1 && os.Args[1] == "extract" {
		code := extractCommand(ctx, os.Args[2:], os.Getenv, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	defer stop()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "worker", cfg.LogLevel)
	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()
	uploadSvc, err := uploads.NewService(pool, uploads.Config{
		Dir: cfg.Uploads.Dir, MaxArchiveBytes: cfg.Uploads.MaxArchiveBytes, MaxConcurrent: cfg.Uploads.MaxConcurrent,
	})
	if err != nil {
		return err
	}
	defer func() { _ = uploadSvc.Close() }()

	logger.Info("worker ready", "db", cfg.DB)
	var wg sync.WaitGroup
	wg.Go(func() {
		runEvery(ctx, sessionPurgeInterval, func(ctx context.Context) {
			purgeSessions(ctx, sqlc.New(pool), cfg.Session.IdleTimeout, logger)
		})
	})
	wg.Go(func() {
		runEvery(ctx, uploadPurgeInterval, func(ctx context.Context) {
			purgeUploads(ctx, uploadSvc, logger)
		})
	})
	wg.Go(func() {
		runEvery(ctx, storageSweepInterval, func(ctx context.Context) {
			sweepStorage(ctx, uploadSvc, logger)
		})
	})
	wg.Wait()
	logger.Info("shutting down")
	return nil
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

func purgeUploads(ctx context.Context, svc *uploads.Service, logger *slog.Logger) {
	n, err := svc.PurgeUnused(ctx)
	if err != nil {
		if ctx.Err() == nil {
			logger.Error("delete unused uploads", "error", err)
		}
		return
	}
	if n > 0 {
		logger.Info("unused uploads deleted", "count", n)
	}
}

func sweepStorage(ctx context.Context, svc *uploads.Service, logger *slog.Logger) {
	n, err := svc.Sweep(ctx, logger)
	if err != nil && ctx.Err() == nil {
		logger.Error("sweep upload storage", "error", err)
	}
	if n > 0 {
		logger.Info("upload files removed", "count", n)
	}
}
