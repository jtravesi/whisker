// Command api serves the whisker REST API.
//
// Usage:
//
//	api              serve the API (default)
//	api migrate      apply database migrations and exit
//	api healthcheck  probe the local /api/v1/health endpoint (container healthcheck)
//	api users ...    manage accounts from the command line (see `api users help`)
//	api secrets generate-key  print a new SECRETS_ENCRYPTION_KEY (needs no configuration)
//	api open-certificate  read an uploaded certificate (only for the api itself)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/httpapi"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/logintests"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
	"github.com/jtravesi/whisker/backend/internal/triage"
	"github.com/jtravesi/whisker/backend/internal/trivy"
	"github.com/jtravesi/whisker/backend/internal/uploads"
	"github.com/jtravesi/whisker/backend/internal/zap"
)

// openCertificateCommand is the process where certificates are opened.
const openCertificateCommand = "open-certificate"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	switch cmd {
	case "serve", "migrate", "healthcheck", "users", "secrets", openCertificateCommand:
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (want serve, migrate, healthcheck, users or secrets)\n", cmd)
		os.Exit(2)
	}

	if cmd == "secrets" {
		if len(os.Args) != 3 || os.Args[2] != "generate-key" {
			fmt.Fprintln(os.Stderr, "usage: api secrets generate-key")
			os.Exit(2)
		}
		fmt.Println(secrets.GenerateKey())
		return
	}

	if cmd == "healthcheck" {
		// Needs no database settings: it only calls the local endpoint.
		if err := healthcheck(os.Getenv("HTTP_ADDR")); err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck failed:", err)
			os.Exit(1)
		}
		return
	}

	if cmd == openCertificateCommand {
		// The api runs it for an uploaded file (signin.Opener), without any
		// setting: it must not reach them.
		if err := signin.ServeOpen(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "api", cfg.LogLevel)
	if cmd == "serve" || cmd == "users" {
		// Fail fast, before touching the database (SEC-40).
		if err := cfg.RequireSecretsKey(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "migrate":
		err = migrate(ctx, cfg, logger)
	case "users":
		err = usersCommand(ctx, cfg, logger, os.Args[2:], os.Stdout)
	default:
		err = serve(ctx, cfg, logger)
	}
	if err != nil {
		logger.Error("exiting", "command", cmd, "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()

	authSvc, err := newAuthService(pool, cfg, logger)
	if err != nil {
		return err
	}
	if err := bootstrapAdmin(ctx, authSvc, cfg.Bootstrap, logger); err != nil {
		return err
	}
	projectSvc := projects.NewService(pool)
	uploadSvc, err := uploads.NewService(pool, uploads.Config{
		Dir: cfg.Uploads.Dir, MaxArchiveBytes: cfg.Uploads.MaxArchiveBytes, MaxConcurrent: cfg.Uploads.MaxConcurrent,
		CodeRetention: cfg.Uploads.CodeRetention,
	})
	if err != nil {
		return err
	}
	defer func() { _ = uploadSvc.Close() }()
	box, err := newBox(cfg)
	if err != nil {
		return err
	}
	// The tools the worker runs (cmd/worker registers the same ones).
	scanSvc := scans.NewService(pool, scans.Config{
		Available: []string{opengrep.Name, trivy.SCA, trivy.Secrets}, NeedDatabase: []string{trivy.SCA},
		OnTargets: []string{zap.Name}, TargetTimeLimit: cfg.ZapTimeout, Box: box,
		Correlated: []string{opengrep.Name, zap.Name},
	})
	findingSvc := findings.NewService(pool)
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	testUserSvc := testusers.NewService(pool, box, signin.NewOpener(self, openCertificateCommand))
	server := httpapi.NewServer(authSvc, audit.NewReader(sqlc.New(pool)), projectSvc, uploadSvc, scanSvc, findingSvc, triage.NewService(pool), targets.NewService(pool, gateway.NewClient(gateway.Socket)), testUserSvc, logintests.NewService(pool, box))
	server.SourceURL = cfg.SourceURL
	handler, err := httpapi.NewRouter(logger, server, authSvc,
		httpapi.RouterConfig{TrustedProxies: cfg.TrustedProxies, Projects: projectSvc, MaxUploadBytes: cfg.Uploads.MaxArchiveBytes})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("api listening", "addr", cfg.HTTPAddr, "db", cfg.DB)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}

// maxConcurrentHashes bounds Argon2id memory: 4 x 19 MiB within the
// container's 256 MiB limit.
const maxConcurrentHashes = 4

// newBox returns what encrypts the values stored at rest (SEC-40).
func newBox(cfg config.Config) (*secrets.Box, error) {
	if err := cfg.RequireSecretsKey(); err != nil {
		return nil, err
	}
	box, err := secrets.New(cfg.SecretsKey)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	return box, nil
}

func newAuthService(pool *pgxpool.Pool, cfg config.Config, logger *slog.Logger) (*auth.Service, error) {
	box, err := newBox(cfg)
	if err != nil {
		return nil, err
	}
	hasher, err := auth.NewHasher(maxConcurrentHashes)
	if err != nil {
		return nil, fmt.Errorf("password hasher: %w", err)
	}
	return auth.NewService(pool, hasher, box, auth.Config{
		IdleTimeout:     cfg.Session.IdleTimeout,
		AbsoluteTimeout: cfg.Session.AbsoluteTimeout,
	}, logger), nil
}

// bootstrapAdmin creates the first admin from BOOTSTRAP_ADMIN_* (SEC-25).
func bootstrapAdmin(ctx context.Context, svc *auth.Service, b config.Bootstrap, logger *slog.Logger) error {
	if !b.Set() {
		hasUsers, err := svc.HasUsers(ctx)
		if err != nil {
			return fmt.Errorf("count users: %w", err)
		}
		if !hasUsers {
			logger.Warn("no users yet: set BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD, " +
				"or run `api users create --username <name> --role admin` in the api container")
		}
		return nil
	}
	created, err := svc.Bootstrap(ctx, b.Username, b.Password)
	if err != nil {
		return err
	}
	if created {
		logger.Warn("first admin created from BOOTSTRAP_ADMIN_*; remove both variables now. "+
			"The admin must set up MFA at first sign-in", "username", b.Username)
		return nil
	}
	logger.Warn("users already exist: BOOTSTRAP_ADMIN_* is ignored; remove both variables")
	return nil
}

func migrate(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()

	m, err := db.NewMigrator(pool)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()

	if err := m.Up(ctx, logger); err != nil {
		return err
	}
	version, err := m.Version(ctx)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	logger.Info("database schema up to date", "version", version)
	return nil
}

// healthcheck calls the health endpoint on the loopback interface, using the
// same HTTP_ADDR validation as the server (config.ParseHTTPAddr).
func healthcheck(addr string) error {
	if strings.TrimSpace(addr) == "" {
		addr = ":8080"
	}
	url, err := config.ParseHTTPAddr(addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // G704: loopback-only URL built by config.ParseHTTPAddr
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: same fixed loopback URL
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
