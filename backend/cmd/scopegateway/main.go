// Command scopegateway is whisker's way out to the targets of dynamic scans
// (SEC-01, SEC-02). For now it answers the api which addresses a name has,
// over a Unix socket (internal/gateway). It has no access to the database,
// Docker or the uploaded code.
//
// `scopegateway healthcheck` asks the local one (container healthcheck).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := gateway.NewClient(gateway.Socket).Health(ctx)
		cancel()
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "healthcheck failed:", err)
			os.Exit(1)
		}
		return
	}
	level, err := config.LoadLogLevel(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "invalid configuration:", err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "scope-gateway", level)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger); err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger) error {
	l, err := gateway.Listen(ctx, gateway.Socket)
	if err != nil {
		return err
	}
	srv := &http.Server{
		// The pure Go resolver, so that every name is resolved the same way.
		Handler:           gateway.Handler((&net.Resolver{PreferGo: true}).LookupNetIP, gateway.StackOwn(stack.File), logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("scope-gateway ready", "socket", gateway.Socket)
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
