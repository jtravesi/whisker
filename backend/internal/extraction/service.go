package extraction

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
)

const (
	// MaxAttempts: sandbox-side failures before an upload is rejected as
	// unsupported. Docker outages do not count.
	MaxAttempts = 3
	// leaseMargin is added to the job timeout: a claim older than both
	// belongs to a worker that stopped mid-job.
	leaseMargin = 5 * time.Minute
	// Paths inside the extraction container. The code mount point exists
	// in the image, owned by the nonroot user, so a new volume mounted
	// there takes that owner.
	archivePath = "/in/archive"
	codePath    = "/var/lib/whisker/code"
	// outcomeTimeout bounds recording an outcome, even during shutdown.
	outcomeTimeout = 10 * time.Second
	// maxLoggedStderr bounds the job's stderr relayed to the worker log.
	maxLoggedStderr = 4 << 10
	sweepBatch      = 1000
	// Kind labels extraction jobs (docker.LabelJob).
	Kind = "extract"
)

// Sandbox is what the service needs from the job runner.
type Sandbox interface {
	Run(ctx context.Context, spec jobs.Spec) (jobs.Result, error)
	RemoveJobs(ctx context.Context, key, value string) (int, error)
	FreshVolume(ctx context.Context, name string, labels map[string]string) error
	RemoveVolume(ctx context.Context, name string) (inUse bool, err error)
	Volumes(ctx context.Context) ([]string, error)
	Cleanup(ctx context.Context, kind string, olderThan time.Duration) (int, error)
}

// Config holds the extraction job's settings.
type Config struct {
	Image         string
	UploadsVolume string
	Timeout       time.Duration
	MemoryBytes   int64
	NanoCPUs      int64
	Concurrency   int
	// Limits are what one archive may expand to; the job enforces them.
	Limits archive.Limits
}

// Service claims uploads and extracts them.
type Service struct {
	pool    *pgxpool.Pool
	sandbox Sandbox
	cfg     Config
	logger  *slog.Logger
	now     func() time.Time
	// poll is how often the queue is checked; retryAfter is the back-off
	// after a failure.
	poll       time.Duration
	retryAfter time.Duration
	// One error log per streak of Docker outages or refusals.
	dockerDown atomic.Bool
	refused    atomic.Bool
}

// NewService returns the extraction service.
func NewService(pool *pgxpool.Pool, sandbox Sandbox, cfg Config, logger *slog.Logger) *Service {
	return &Service{
		pool: pool, sandbox: sandbox, cfg: cfg, logger: logger, now: time.Now,
		poll: 2 * time.Second, retryAfter: time.Minute,
	}
}

// Run extracts uploads until ctx is cancelled, at most cfg.Concurrency at
// a time, then waits for the jobs in progress to stop.
func (s *Service) Run(ctx context.Context) {
	slots := make(chan struct{}, max(s.cfg.Concurrency, 1))
	var wg sync.WaitGroup
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
	fill:
		for {
			select {
			case slots <- struct{}{}:
			default:
				break fill
			}
			claim, ok := s.claim(ctx)
			if !ok {
				<-slots
				break
			}
			wg.Go(func() {
				defer func() { <-slots }()
				s.Process(ctx, claim)
			})
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-ticker.C:
		}
	}
}

// Claim is an upload claimed for extraction.
type Claim struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	FileName  string
	Attempts  int
	// StartedAt is the claim's token: outcomes are recorded only while
	// the row still carries it.
	StartedAt time.Time
}

func (s *Service) claim(ctx context.Context) (Claim, bool) {
	c, ok, err := s.Claim(ctx)
	if err != nil && ctx.Err() == nil {
		s.logger.ErrorContext(ctx, "claim an upload for extraction", "error", err)
	}
	return c, ok && err == nil
}

// Claim takes the next upload waiting for extraction, if any.
func (s *Service) Claim(ctx context.Context) (Claim, bool, error) {
	now := s.now()
	row, err := sqlc.New(s.pool).ClaimExtraction(ctx, sqlc.ClaimExtractionParams{
		Now: now, LeaseExpiredBefore: now.Add(-(s.cfg.Timeout + leaseMargin)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Claim{}, false, nil
	}
	if err != nil {
		return Claim{}, false, err
	}
	if row.ExtractStartedAt == nil {
		return Claim{}, false, errors.New("claim returned no start time")
	}
	return Claim{
		ID: row.ID, ProjectID: row.ProjectID, FileName: row.FileName,
		Attempts: int(row.ExtractAttempts), StartedAt: *row.ExtractStartedAt,
	}, true, nil
}

// spec is the extraction job for an upload: the archive read-only through
// a subpath of the uploads volume, the code volume as the only writable
// path.
func (s *Service) spec(id uuid.UUID, volume string) jobs.Spec {
	lim := s.cfg.Limits
	return jobs.Spec{
		Kind:       Kind,
		Image:      s.cfg.Image,
		Entrypoint: []string{"/usr/local/bin/worker"},
		Cmd:        []string{"extract", "--archive", archivePath, "--dest", codePath},
		Env: []string{
			"UPLOAD_MAX_EXTRACTED_MB=" + strconv.FormatInt(lim.MaxBytes>>20, 10),
			"UPLOAD_MAX_FILES=" + strconv.Itoa(lim.MaxEntries),
			"UPLOAD_MAX_PATH_BYTES=" + strconv.Itoa(lim.MaxPathBytes),
			"UPLOAD_MAX_PATH_DEPTH=" + strconv.Itoa(lim.MaxDepth),
		},
		Mounts: []jobs.Mount{
			{Volume: s.cfg.UploadsVolume, Subpath: id.String(), Target: archivePath, ReadOnly: true},
			{Volume: volume, Target: codePath},
		},
		Labels: map[string]string{docker.LabelUpload: id.String()},
		Limits: jobs.Limits{NanoCPUs: s.cfg.NanoCPUs, MemoryBytes: s.cfg.MemoryBytes, Timeout: s.cfg.Timeout},
	}
}

// Process extracts one claimed upload and records the outcome.
func (s *Service) Process(ctx context.Context, c Claim) {
	log := s.logger.With("upload_id", c.ID, "project_id", c.ProjectID)
	volume := docker.CodeVolumeName(c.ID)
	// This claim owns the upload: any job still around for it was left by
	// a worker that stopped, and may hold the volume.
	n, err := s.sandbox.RemoveJobs(ctx, docker.LabelUpload, c.ID.String())
	if err != nil {
		s.retry(ctx, log, c, err)
		return
	}
	if n > 0 {
		log.WarnContext(ctx, "removed jobs left by an earlier claim", "count", n)
	}
	if err := s.sandbox.FreshVolume(ctx, volume, map[string]string{docker.LabelUpload: c.ID.String()}); err != nil {
		s.retry(ctx, log, c, err)
		return
	}
	res, err := s.sandbox.Run(ctx, s.spec(c.ID, volume))
	if err != nil {
		s.retry(ctx, log, c, err)
		return
	}
	if s.dockerDown.Swap(false) {
		log.InfoContext(ctx, "docker is reachable again")
	}
	s.refused.Store(false)
	stderr := res.Stderr[:min(len(res.Stderr), maxLoggedStderr)]

	switch {
	case res.TimedOut || res.OOMKilled:
		// It needed more time or memory than allowed: a limit.
		log.WarnContext(ctx, "extraction job exceeded its limits",
			"timed_out", res.TimedOut, "oom_killed", res.OOMKilled, "stderr", string(stderr))
		s.reject(ctx, log, c, archive.ReasonTooLarge)
		return
	case res.ExitCode != 0:
		log.ErrorContext(ctx, "extraction job failed", "exit_code", res.ExitCode, "stderr", string(stderr))
		s.sandboxFailure(ctx, log, c)
		return
	}
	if res.StdoutTruncated {
		log.ErrorContext(ctx, "extraction job printed too much", "stderr", string(stderr))
		s.sandboxFailure(ctx, log, c)
		return
	}
	out, err := ParseOutput(res.Stdout, s.cfg.Limits)
	if err != nil {
		log.ErrorContext(ctx, "extraction job result is invalid", "error", err, "stderr", string(stderr))
		s.sandboxFailure(ctx, log, c)
		return
	}
	if out.Status == StatusRejected {
		// The details are in the job's log, never shown to users (SEC-53).
		log.WarnContext(ctx, "archive rejected", "reason", out.Reason, "stderr", string(stderr))
		s.reject(ctx, log, c, out.Reason)
		return
	}
	log.DebugContext(ctx, "extraction job output", "stderr", string(stderr))
	s.ready(ctx, log, c, *out.Result)
}

// outcomeCtx records an outcome even while the worker shuts down.
func outcomeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), outcomeTimeout)
}

func (s *Service) ready(ctx context.Context, log *slog.Logger, c Claim, r archive.Result) {
	var root *string
	if r.Root != "" {
		root = &r.Root
	}
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	n, err := sqlc.New(s.pool).MarkExtractionReady(octx, sqlc.MarkExtractionReadyParams{
		ID: c.ID, StartedAt: c.StartedAt, Now: s.now(),
		// ParseOutput bounded every count by the limits, which fit int32.
		ExtractedFiles:   new(int32(r.Files)), //nolint:gosec // bounded by ParseOutput
		ExtractedBytes:   new(r.Bytes),
		SkippedSymlinks:  new(int32(r.Skipped.Symlinks)),  //nolint:gosec // bounded by ParseOutput
		SkippedHardlinks: new(int32(r.Skipped.Hardlinks)), //nolint:gosec // bounded by ParseOutput
		SkippedSpecial:   new(int32(r.Skipped.Special)),   //nolint:gosec // bounded by ParseOutput
		RootDir:          root,
	})
	switch {
	case err != nil:
		log.ErrorContext(ctx, "record extraction", "error", err)
	case n == 0:
		log.WarnContext(ctx, "extraction finished after its claim was taken over")
	default:
		log.InfoContext(ctx, "archive extracted", "files", r.Files, "bytes", r.Bytes, "skipped", r.Skipped)
	}
}

// reject marks the upload rejected, which deletes its files (F-003), and
// audits it.
func (s *Service) reject(ctx context.Context, log *slog.Logger, c Claim, reason archive.Reason) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	var recorded bool
	err := pgx.BeginFunc(octx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		now := s.now()
		projectName, err := q.MarkExtractionRejected(octx, sqlc.MarkExtractionRejectedParams{
			ID: c.ID, StartedAt: c.StartedAt, Now: now, RejectReason: new(string(reason)),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // the claim was taken over: the upload is not ours
		}
		if err != nil {
			return err
		}
		recorded = true
		// A scan launched on this upload was waiting for it: it fails, and
		// its jobs never run (F-004).
		scans, err := q.FailScanForUpload(octx, sqlc.FailScanForUploadParams{UploadID: &c.ID, Now: now})
		if err != nil {
			return err
		}
		for _, id := range scans {
			if err := q.CancelScanJobs(octx, sqlc.CancelScanJobsParams{ScanID: id, Now: now}); err != nil {
				return err
			}
		}
		return audit.Record(octx, q, now, audit.Event{
			Action: audit.ActionUploadRejected, Project: &c.ProjectID, Success: false, Reason: string(reason),
			Details: map[string]any{
				"project_name": projectName, "upload_id": c.ID.String(), "file_name": c.FileName, "via": "extraction",
			},
		})
	})
	if err != nil {
		log.ErrorContext(ctx, "record rejection", "error", err)
		return
	}
	if !recorded {
		// Another claim owns the upload and its volume now.
		log.WarnContext(ctx, "extraction finished after its claim was taken over")
		return
	}
	// The storage sweep removes it too; this frees the space sooner.
	if _, err := s.sandbox.RemoveVolume(octx, docker.CodeVolumeName(c.ID)); err != nil {
		log.WarnContext(ctx, "remove the rejected upload's volume; the sweep retries", "error", err)
	}
}

// sandboxFailure counts a failure inside the sandbox. After MaxAttempts
// the archive is rejected as unsupported: it keeps breaking the extractor.
func (s *Service) sandboxFailure(ctx context.Context, log *slog.Logger, c Claim) {
	if c.Attempts+1 >= MaxAttempts {
		log.ErrorContext(ctx, "extraction keeps failing; rejecting the upload", "attempts", c.Attempts+1)
		s.reject(ctx, log, c, archive.ReasonUnsupported)
		return
	}
	s.requeue(ctx, log, c, 1, s.now().Add(s.retryAfter))
}

// retry puts the upload back after a failure outside the job: Docker or
// the proxy unreachable or refusing the job (a configuration problem), or
// the worker shutting down. It does not count as an attempt: none of these
// is the archive's fault.
func (s *Service) retry(ctx context.Context, log *slog.Logger, c Claim, err error) {
	switch {
	case ctx.Err() != nil:
		s.requeue(ctx, log, c, 0, s.now())
		return
	case errors.Is(err, jobs.ErrRefused):
		if !s.refused.Swap(true) {
			log.ErrorContext(ctx, "docker refused the extraction job: check that EXTRACT_IMAGE exists and that the EXTRACT_* limits fit the proxy's DOCKER_PROXY_MAX_*; extraction retries", "error", err)
		} else {
			log.DebugContext(ctx, "docker still refuses the extraction job", "error", err)
		}
	case errors.Is(err, jobs.ErrDocker):
		if !s.dockerDown.Swap(true) {
			log.ErrorContext(ctx, "docker is unreachable or failing; extraction retries", "error", err)
		} else {
			log.DebugContext(ctx, "docker is still unreachable or failing", "error", err)
		}
	default:
		log.ErrorContext(ctx, "extraction job could not run", "error", err)
	}
	s.requeue(ctx, log, c, 0, s.now().Add(s.retryAfter))
}

func (s *Service) requeue(ctx context.Context, log *slog.Logger, c Claim, attempts int32, after time.Time) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	_, err := sqlc.New(s.pool).RetryExtraction(octx, sqlc.RetryExtractionParams{
		ID: c.ID, StartedAt: c.StartedAt, After: after, AddAttempts: attempts,
	})
	if err != nil {
		log.ErrorContext(ctx, "requeue extraction; the lease expires instead", "error", err)
	}
}

// Sweep removes the code volumes of uploads whose code was deleted (by a
// Manager, by retention or because they were rejected) or whose record is
// gone, and job containers left by a worker that stopped mid-job. A volume
// still in use is kept for the next sweep.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	var errs []error
	removed, err := s.sandbox.Cleanup(ctx, Kind, s.cfg.Timeout+leaseMargin)
	if err != nil {
		errs = append(errs, err)
	}
	names, err := s.sandbox.Volumes(ctx)
	if err != nil {
		return removed, errors.Join(append(errs, err)...)
	}
	candidates := make(map[uuid.UUID]string)
	for _, name := range names {
		if !docker.IsCodeVolumeName(name) {
			continue
		}
		id, err := uuid.Parse(name[len(docker.CodeVolumePrefix):])
		if err != nil {
			continue
		}
		candidates[id] = name
	}
	ids := make([]uuid.UUID, 0, len(candidates))
	for id := range candidates {
		ids = append(ids, id)
	}
	q := sqlc.New(s.pool)
	for start := 0; start < len(ids); start += sweepBatch {
		states, err := q.CodeUploadFileStates(ctx, ids[start:min(start+sweepBatch, len(ids))])
		if err != nil {
			return removed, errors.Join(append(errs, err)...)
		}
		for _, st := range states {
			if !st.FilesDeleted {
				delete(candidates, st.ID) // live upload: keep
			}
		}
	}
	for _, name := range candidates {
		inUse, err := s.sandbox.RemoveVolume(ctx, name)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("remove %s: %w", name, err))
		case !inUse:
			removed++
		}
	}
	return removed, errors.Join(errs...)
}
