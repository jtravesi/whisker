// Command worker runs background jobs: extracting uploaded archives and
// running scan tool jobs (F-004) in sandboxed containers (through the
// dockerproxy service, SEC-12), login tests (F-008), purging expired
// sessions, deleting unused code uploads and sweeping the upload storage and
// the extracted-code volumes.
//
// `worker extract` is a one-shot command instead: it extracts one uploaded
// archive and is meant to run inside a sandboxed container (F-003).
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/extraction"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/logging"
	"github.com/jtravesi/whisker/backend/internal/logintests"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/trivy"
	"github.com/jtravesi/whisker/backend/internal/trivydb"
	"github.com/jtravesi/whisker/backend/internal/uploads"
	"github.com/jtravesi/whisker/backend/internal/zap"
)

const (
	sessionPurgeInterval = time.Hour
	uploadPurgeInterval  = time.Hour
	storageSweepInterval = 10 * time.Minute
	dockerSweepTimeout   = 5 * time.Minute
	// How soon a scan can use a new vulnerability database.
	databaseCheckInterval = time.Minute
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
	// To sign in as the test users (SEC-40).
	if err := cfg.RequireSecretsKey(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	jobsCfg, err := config.LoadJobs(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid configuration:", err)
		os.Exit(2)
	}
	logger := logging.New(os.Stdout, "worker", cfg.LogLevel)
	if err := run(ctx, cfg, jobsCfg, logger); err != nil {
		logger.Error("exiting", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg config.Config, jobsCfg config.Jobs, logger *slog.Logger) error {
	if err := checkMemory(jobsCfg, os.ReadFile); err != nil {
		return err
	}
	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()
	uploadSvc, err := uploads.NewService(pool, uploads.Config{
		Dir: cfg.Uploads.Dir, MaxArchiveBytes: cfg.Uploads.MaxArchiveBytes, MaxConcurrent: cfg.Uploads.MaxConcurrent,
		CodeRetention: cfg.Uploads.CodeRetention,
	})
	if err != nil {
		return err
	}
	defer func() { _ = uploadSvc.Close() }()

	client, err := docker.NewClient(jobsCfg.ProxyURL, nil)
	if err != nil {
		return err
	}
	runner := jobs.NewRunner(client, jobsCfg.UploadsVolume, logger)
	extractor := extraction.NewService(pool, runner, extraction.Config{
		Image: jobsCfg.Extract.Image, UploadsVolume: jobsCfg.UploadsVolume, Timeout: jobsCfg.Extract.Timeout,
		MemoryBytes: jobsCfg.Extract.MemoryBytes, NanoCPUs: jobsCfg.Extract.NanoCPUs, Concurrency: jobsCfg.Extract.Concurrency,
		Limits: archive.Limits{
			MaxBytes: cfg.Uploads.MaxExtractedBytes, MaxEntries: cfg.Uploads.MaxFiles,
			MaxPathBytes: cfg.Uploads.MaxPathBytes, MaxDepth: cfg.Uploads.MaxPathDepth,
		},
	}, logger)
	og := jobsCfg.Opengrep
	opengrepTool, err := opengrep.New(opengrep.Config{
		Image: og.Image, Timeout: og.Timeout, MemoryBytes: og.MemoryBytes, NanoCPUs: og.NanoCPUs,
		MaxOutputBytes: og.MaxOutputBytes, FileTimeout: og.FileTimeout, MaxFileBytes: og.MaxFileBytes,
	}, logger)
	if err != nil {
		return err
	}
	tv := jobsCfg.Trivy
	trivyTools, err := trivy.New(trivy.Config{
		Image: tv.Image, Timeout: tv.Timeout, MemoryBytes: tv.MemoryBytes, NanoCPUs: tv.NanoCPUs,
		MaxOutputBytes: tv.MaxOutputBytes, DBVolume: tv.DBVolume,
		Database: func() (trivydb.Version, error) { return trivydb.Current(tv.DBDir) },
	}, logger)
	if err != nil {
		return err
	}
	// The tools the api offers (cmd/api lists the same ones).
	scheduler, err := scans.NewScheduler(pool, runner, []scans.Tool{opengrepTool, trivyTools.SCA, trivyTools.Secrets}, scans.SchedulerConfig{Concurrency: jobsCfg.ScanConcurrency}, logger)
	if err != nil {
		return err
	}
	z := jobsCfg.Zap
	zapTool, err := zap.New(zap.Config{
		Image: z.Image, Timeout: z.Timeout, Crawl: z.CrawlTimeout, MemoryBytes: z.MemoryBytes, NanoCPUs: z.NanoCPUs,
		MaxOutputBytes: z.MaxOutputBytes, ScansVolume: z.ScansVolume,
	}, logger)
	if err != nil {
		return err
	}
	access := gateway.NewControl(gateway.ControlSocket)
	box, err := secrets.New(cfg.SecretsKey)
	if err != nil {
		return err
	}
	targetScheduler, err := scans.NewTargetScheduler(pool, runner, access, box, []scans.Tool{zapTool},
		// It uses the routes of the code, without those that have a secret.
		scans.SchedulerConfig{Concurrency: z.Concurrency, After: []string{opengrep.Name, trivy.Secrets}}, logger)
	if err != nil {
		return err
	}
	logins, err := logintests.NewWorker(pool, box, runner, access, logintests.Config{Image: z.Image, NanoCPUs: z.NanoCPUs, ScansVolume: z.ScansVolume}, logger)
	if err != nil {
		return err
	}
	checkDocker(ctx, client, []string{jobsCfg.Extract.Image, og.Image, tv.Image, z.Image}, logger)

	logger.Info("worker ready", "db", cfg.DB, "jobs", jobsCfg)
	var wg sync.WaitGroup
	wg.Go(func() { extractor.Run(ctx) })
	wg.Go(func() { scheduler.Run(ctx) })
	wg.Go(func() { targetScheduler.Run(ctx) })
	wg.Go(func() { logins.Run(ctx) })
	// Docker sweeps run apart from the storage sweep: a Docker outage must
	// not hold up the removal of deleted archives.
	wg.Go(func() {
		runEvery(ctx, storageSweepInterval, func(ctx context.Context) {
			sweepVolumes(ctx, extractor, []sweeper{scheduler, targetScheduler, logins}, logger)
		})
	})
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
	wg.Go(func() {
		runEvery(ctx, databaseCheckInterval, func(ctx context.Context) {
			if err := publishDatabase(ctx, sqlc.New(pool), tv.DBDir); err != nil && ctx.Err() == nil {
				logger.Error("check the vulnerability database", "error", err)
			}
		})
	})
	wg.Wait()
	logger.Info("shutting down")
	return nil
}

// runEvery runs job now and then on every tick until ctx is cancelled.
// cgroupMemoryMax is where cgroup v2 publishes the container's memory limit.
const cgroupMemoryMax = "/sys/fs/cgroup/memory.max"

// memoryNeed estimates the worker's memory when every tool job and a login
// test finish at once: each holds up to its output cap while it is parsed (the
// bytes read, buffer growth and the decoded values).
func memoryNeed(j config.Jobs) int64 {
	return 64<<20 + logintests.MemoryNeed + int64(j.ScanConcurrency)*4*int64(max(j.Opengrep.MaxOutputBytes, j.Trivy.MaxOutputBytes)) +
		int64(j.Zap.Concurrency)*4*int64(j.Zap.MaxOutputBytes)
}

// checkMemory refuses settings the worker's own memory limit cannot hold,
// which would get it killed, with its jobs rerun, whenever they finish
// together. Without a cgroup v2 limit there is nothing to check.
func checkMemory(j config.Jobs, read func(string) ([]byte, error)) error {
	b, err := read(cgroupMemoryMax)
	if err != nil {
		return nil //nolint:nilerr // no cgroup v2 limit to check against
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil //nolint:nilerr // "max": no limit
	}
	if need := memoryNeed(j); need > limit {
		return fmt.Errorf("the worker's memory limit (%d MiB) is below what %d tool jobs and a login test may need while their output is parsed (%d MiB): "+
			"raise it in docker-compose.yml or lower SCAN_CONCURRENCY, OPENGREP_MAX_OUTPUT_MB, TRIVY_MAX_OUTPUT_MB, ZAP_CONCURRENCY or ZAP_MAX_OUTPUT_MB",
			limit>>20, j.ScanConcurrency+j.Zap.Concurrency, need>>20)
	}
	return nil
}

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

// publishDatabase records the date of the vulnerability database on the
// worker's volume, for the api, which has no access to it (F-005).
func publishDatabase(ctx context.Context, q *sqlc.Queries, dir string) error {
	v, err := trivydb.Current(dir)
	switch {
	case errors.Is(err, trivydb.ErrNone) || errors.Is(err, fs.ErrNotExist):
		return q.ClearVulnerabilityDB(ctx)
	case err != nil:
		return err
	}
	return q.SetVulnerabilityDB(ctx, v.UpdatedAt)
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
	if err != nil && ctx.Err() == nil {
		logger.Error("delete unused uploads", "error", err)
	}
	if n > 0 {
		logger.Info("unused uploads deleted", "count", n)
	}
	n, err = svc.PurgeExpired(ctx)
	if err != nil && ctx.Err() == nil {
		logger.Error("delete expired code", "error", err)
	}
	if n > 0 {
		logger.Info("expired code deleted", "count", n)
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

// sweeper removes the containers of its jobs that were left.
type sweeper interface {
	Sweep(ctx context.Context) (int, error)
}

func sweepVolumes(ctx context.Context, svc *extraction.Service, sweepers []sweeper, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, dockerSweepTimeout)
	defer cancel()
	n, err := svc.Sweep(ctx)
	if err != nil && ctx.Err() == nil {
		logger.Warn("sweep job containers and code volumes", "error", err)
	}
	if n > 0 {
		logger.Info("job containers and code volumes removed", "count", n)
	}
	for _, s := range sweepers {
		n, err = s.Sweep(ctx)
		if err != nil && ctx.Err() == nil {
			logger.Warn("sweep scan job containers", "error", err)
		}
		if n > 0 {
			logger.Info("scan job containers removed", "count", n)
		}
	}
}

// checkDocker reports at start-up whether the proxy answers and the job
// images (extraction, scan tools) are present. Jobs never pull images.
// Failures are logged only: the worker keeps its other jobs running and
// jobs retry.
func checkDocker(ctx context.Context, client *docker.Client, images []string, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		logger.Error("docker proxy is unreachable; jobs wait for it", "error", err)
		return
	}
	for _, image := range images {
		ok, err := client.ImageExists(ctx, image)
		switch {
		case err != nil:
			logger.Error("check a job image", "image", image, "error", err)
		case !ok:
			logger.Error("job image is missing: run make up to build it", "image", image)
		}
	}
}
