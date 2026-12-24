// Command dockerproxy is whisker's gate to the Docker daemon (SEC-12). It
// runs in its own container with the Docker socket, on an internal network
// that only the worker joins, and forwards the few Engine API calls the
// job runner needs after checking them (internal/dockerproxy). It also tells
// the scope-gateway which networks and ports are whisker's (internal/stack).
//
// `dockerproxy healthcheck` pings the local proxy (container healthcheck).
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

func main() {
	cfg, err := config.LoadProxy(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(cfg.Listen))
	}
	logger := logging.New(os.Stdout, "dockerproxy", cfg.LogLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	proxy := dockerproxy.New(dockerproxy.Policy{
		Images: cfg.Images, UploadsVolume: cfg.UploadsVolume, TrivyDBVolume: cfg.TrivyDBVolume, GatewayScansVolume: cfg.GatewayScansVolume,
		MaxMemory: cfg.MaxMemory, MaxNanoCPUs: cfg.MaxNanoCPUs, MaxPids: cfg.MaxPids, MaxLogBytes: cfg.MaxLogBytes,
	}, "http://docker", dockerproxy.UnixClient(cfg.Socket), logger)

	// For the scope-gateway. Before listening, so that it is there once this
	// service is healthy; if it fails, no target can be saved until it works.
	self, err := os.Hostname()
	if err == nil {
		err = proxy.WriteStack(ctx, self, stack.File)
	}
	if err != nil {
		logger.Error("the networks of the stack could not be written", "error", err)
	}
	go proxy.KeepStack(ctx, self, stack.File)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		// No read or write timeout: a wait call lasts as long as its job,
		// and a read deadline would cancel its context. Bodies are capped.
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 16 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("docker proxy ready", "listen", cfg.Listen, "images", cfg.Images, "uploads_volume", cfg.UploadsVolume, "trivy_db_volume", cfg.TrivyDBVolume,
		"gateway_scans_volume", cfg.GatewayScansVolume)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func healthcheck(listen string) int {
	u, err := config.ProxyHealthURL(listen)
	if err != nil {
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u) //nolint:noctx // one-shot probe with a client timeout
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
