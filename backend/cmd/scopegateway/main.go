// Command scopegateway is whisker's way out to the targets of dynamic scans
// (SEC-01, SEC-02): it tells the api which addresses a name has, and it is
// the proxy of each scan (internal/gateway). It only listens on Unix sockets,
// and has no access to the database, Docker or the uploaded code.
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
	"sync"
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
	// The pure Go resolver, so that every name is resolved the same way.
	lookup := (&net.Resolver{PreferGo: true}).LookupNetIP
	own := gateway.StackOwn(stack.File)
	scans, err := gateway.NewScans(gateway.ScansDir, gateway.Network{
		Lookup: lookup, Own: own, Dial: (&net.Dialer{}).DialContext,
	}, logger)
	if err != nil {
		return err
	}
	// If one part stops, the others do too.
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(func() { scans.Run(ctx) })

	failed := make(chan error, 2)
	// The control socket first: when the healthcheck passes, both answer.
	for _, s := range []struct {
		socket  string
		handler http.Handler
	}{
		{gateway.ControlSocket, scans.Handler()},
		{gateway.Socket, gateway.Handler(lookup, own, logger)},
	} {
		l, err := gateway.Listen(ctx, s.socket)
		if err != nil {
			return err
		}
		srv := &http.Server{
			Handler:           s.handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    16 << 10,
		}
		wg.Go(func() {
			<-ctx.Done()
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdown)
		})
		wg.Go(func() {
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		})
	}
	logger.Info("scope-gateway ready", "socket", gateway.Socket, "control", gateway.ControlSocket)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		return nil
	}
}
