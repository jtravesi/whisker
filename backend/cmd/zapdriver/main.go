// Command zapdriver runs one ZAP job (F-007). It is the program of the ZAP
// image (tools/zap): the worker gives it the job in a variable, and it writes
// the result to its output. See internal/zap/driver.
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jtravesi/whisker/backend/internal/zap/driver"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var cfg report.Config
	err := json.Unmarshal([]byte(os.Getenv(report.ConfigEnv)), &cfg)
	if err == nil {
		err = driver.Run(ctx, cfg, os.Stdout, log)
	}
	stop()
	if err != nil {
		log.Error("the job failed", "error", err)
		os.Exit(1)
	}
}
