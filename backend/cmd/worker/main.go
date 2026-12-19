// Command worker runs scan pipelines and launches tool containers.
//
// In this skeleton it only connects to the database and waits for a stop
// signal; the job runner arrives with the tool job runner item of v0.1.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/logging"
)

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
	<-ctx.Done()
	logger.Info("shutting down")
}
