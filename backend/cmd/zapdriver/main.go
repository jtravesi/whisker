// Command zapdriver is the program of the ZAP image (tools/zap). It runs one
// ZAP job (F-007, F-008), or one login test (F-008), which only uses the
// browser of the image. The worker gives it the job in a variable, and it writes the
// result to its output. See internal/zap/driver and internal/signin/engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/zap/driver"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var err error
	if raw, ok := os.LookupEnv(engine.ConfigEnv); ok {
		err = loginTest(ctx, raw, log)
	} else {
		var cfg report.Config
		var creds engine.Credentials
		if err = json.Unmarshal([]byte(os.Getenv(report.ConfigEnv)), &cfg); err == nil && cfg.SignIn != nil {
			creds, err = credentials(ctx)
		}
		if err == nil {
			err = driver.Run(ctx, cfg, creds, os.Stdout, log)
		}
	}
	stop()
	if err != nil {
		log.Error("the job failed", "error", err)
		os.Exit(1)
	}
}

func loginTest(ctx context.Context, raw string, log *slog.Logger) error {
	var cfg engine.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return err
	}
	creds, err := credentials(ctx)
	if err != nil {
		return err
	}
	return engine.Run(ctx, cfg, creds, filepath.Join(report.ScanDir, gateway.ScanSocket), os.Stdout, log)
}

// credentials reads those that the worker left, before anything else runs in
// the container.
func credentials(ctx context.Context) (engine.Credentials, error) {
	secret, err := gateway.ReadHandover(ctx, report.ScanDir)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	var creds engine.Credentials
	if json.Unmarshal(secret, &creds) != nil {
		return nil, errors.New("invalid credentials in the handover") // never what they are
	}
	return creds, nil
}
