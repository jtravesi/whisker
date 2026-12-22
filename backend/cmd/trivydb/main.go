// Command trivydb is the trivy-db service (F-005): it keeps Trivy's
// vulnerability database up to date on a volume that scan jobs mount
// read-only. It is the only part of SAST with a route to the internet
// (SEC-11), and has no access to code, PostgreSQL or Docker.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/trivydb"
)

func main() {
	cfg, err := config.LoadTrivyDB(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "trivydb", cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("vulnerability database updater ready", "repositories", cfg.Repositories, "check_interval", cfg.CheckInterval.String())
	trivydb.NewUpdater(cfg.Dir, cfg.CheckInterval, trivydb.TrivyDownload("/usr/local/bin/trivy", cfg.Repositories), logger).Run(ctx)
	logger.Info("shutting down")
}
