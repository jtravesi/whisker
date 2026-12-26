package scans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/testusers"
	"github.com/jtravesi/whisker/backend/internal/vulns"
)

const (
	// leaseMargin is added to the longest tool timeout: a claim older than
	// both belongs to a worker that stopped mid-job.
	leaseMargin = 5 * time.Minute
	// outcomeTimeout bounds recording an outcome, even during shutdown.
	outcomeTimeout = 10 * time.Second
	// findingTimeout is the extra time of a done job per finding it can
	// store or fix (MaxFindings: 100 s more).
	findingTimeout = 5 * time.Millisecond
	// maxLoggedStderr bounds the tool's stderr relayed to the worker log.
	maxLoggedStderr = 4 << 10
	// CodePath is where tools find the extracted code, read-only, unless
	// they need it elsewhere.
	CodePath = "/src"
)

// ErrOutputTooLarge is returned by Tool.Parse when the output is over the
// tool's cap. The job fails with output_too_large.
var ErrOutputTooLarge = errors.New("tool output is over the size limit")

// ErrNotReady is returned by Tool.Spec when something the tool needs is
// missing for now. The job goes back to the queue.
var ErrNotReady = errors.New("tool is not ready")

// ToolJob is a claimed job, as a Tool sees it.
type ToolJob struct {
	ID        uuid.UUID
	ScanID    uuid.UUID
	ProjectID uuid.UUID
	UploadID  uuid.UUID
	Tool      string
	// CodeVolume holds the extracted code; mount it at CodePath, or
	// elsewhere if the tool needs it. Every
	// mount of a tool job is made read-only.
	CodeVolume string
	// RootDir is the archive's only top-level folder, or empty (F-011).
	RootDir string
	// Target is set for dynamic scans, which have no code.
	Target *Target
	// StartedAt is the claim's token: outcomes are recorded only while
	// the row still carries it.
	StartedAt time.Time
}

// Target is what a dynamic scan runs against (F-007), as it was when the scan
// was launched.
type Target struct {
	ID       uuid.UUID
	StartURL string
	Scope    scope.Scope
	// Full adds the active scan.
	Full bool
	// Access is the ID of this run in the scope-gateway.
	Access uuid.UUID
	// RequestsPerSecond and AcceptInvalidCerts are for the scope-gateway.
	RequestsPerSecond  int
	AcceptInvalidCerts bool
	LaunchedBy         uuid.UUID
	// TestUser is who a gray box scan signs in as.
	TestUser *uuid.UUID
	// SignInRequests are those that a passive gray box scan may send besides
	// GET, HEAD and OPTIONS.
	SignInRequests []gateway.Request
	// SignIn is how to sign in, in a gray box scan, once it starts.
	SignIn *SignIn

	account testusers.Account
}

// SignIn is a test user, for a job that signs in as it (F-008).
type SignIn struct {
	Config engine.Config
	// Hide has its credentials.
	Hide *signin.Hider
}

// MaxFindings bounds the findings of one tool job; a tool's parser
// reports more as ErrOutputTooLarge.
const MaxFindings = 20000

// Finding is one normalised finding of a tool job (F-004, F-013). Every
// field is plain text from the tool's adapter, which takes the metadata
// from its own rule tables, never from the tool's output (SEC-15).
type Finding struct {
	Category     string
	ToolVersion  string
	RuleID       string
	Title        string
	Description  string
	CWE          []int
	OWASP        string
	Confidence   string
	CVSS31Vector string
	CVSS31Score  float64
	CVSS40Vector string
	CVSS40Score  float64
	// The source did not publish that CVSS version (F-013).
	CVSS31Estimated, CVSS40Estimated bool
	// File is relative to the code root. Lines are set for code and
	// secrets; columns and Snippet for code only.
	File      string
	StartLine int
	StartCol  int
	EndLine   int
	EndCol    int
	Snippet   string
	// SameAs is what identifies it instead of its own rule and code, or nil.
	// For CategorySAST only.
	SameAs *Identity
	// Context is the code around it, or nil. For CategorySAST only.
	Context *CodeContext
	// Flow is how the value gets to it, or nil. For CategorySAST only.
	Flow *Flow
	// Dependency is set for CategorySCA only.
	Dependency *Dependency
	// SecretType is set for CategorySecrets only. The secret itself, and
	// the line it is in, must never be part of a finding (SEC-42).
	SecretType string
	// HTTP is set for CategoryDAST only.
	HTTP *HTTP
}

// Identity is the finding that another one takes the place of. The
// vulnerability is still the same (F-011).
type Identity struct {
	RuleID, Snippet string
	Line, Col       int
}

// CodeContext is the lines just before and after a finding's, without line
// breaks. They are plain text, and not part of what identifies it.
type CodeContext struct {
	Before, After []string
}

// Flow is how a value gets from a request to a flaw in the code. It is plain
// text, and not part of what identifies the flaw.
type Flow struct {
	// Steps start with one StepSource and end with one StepSink, with at most
	// MaxFlowSteps StepMiddle between them.
	Steps []FlowStep
	// Params of the request that carry it, at most MaxFlowParams. None when
	// the code does not say.
	Params []FlowParam
}

// FlowStep is a line that the value goes through.
type FlowStep struct {
	Kind string
	// File is relative to the code root.
	File string
	Line int
	Code string
}

// Kinds of steps.
const (
	StepSource = "source"
	StepMiddle = "step"
	StepSink   = "sink"
)

// FlowParam is a parameter of a request, and its place there: one of
// ParamPlaces.
type FlowParam struct {
	Name, Place string
}

// ParamPlaces are the parts of a request that have parameters.
var ParamPlaces = []string{"query", "body", "path", "header", "cookie"}

// HTTP is where a dynamic scan found something, and the request and response
// that show it (F-013).
type HTTP struct {
	Method string
	URL    string
	// Param is the parameter, header or cookie, or empty.
	Param string
	// Evidence is the part of the response that shows it, or empty.
	Evidence          string
	Request, Response HTTPMessage
	// Passive: the rule only reads responses, so its finding is one for the
	// whole host (F-011).
	Passive bool
	// URLs affected, at most MaxURLs, and how many there were.
	URLs     []string
	URLTotal int
	// Unsure: the request was sent while the session was lost (F-008).
	Unsure bool
}

// HTTPMessage is a request or a response, with its secrets masked.
type HTTPMessage struct {
	Text string
	// Cut: there was more, which is not kept.
	Cut bool
	// BinaryType and BinarySize describe a body that is not text.
	BinaryType string
	BinarySize int64
}

// Finding categories.
const (
	CategorySAST    = "sast"
	CategorySCA     = "sca"
	CategorySecrets = "secrets"
	CategoryDAST    = "dast"
)

// Dependency is a vulnerable package in a lockfile or manifest.
type Dependency struct {
	Package          string
	InstalledVersion string
	// FixedVersion is empty when no version fixes it.
	FixedVersion string
	Ecosystem    string
}

// Files counts what the tool looked at.
type Files struct {
	Scanned, Skipped, Errored int
}

// Outcome is what a finished tool job produced.
type Outcome struct {
	Findings []Finding
	// Files is nil for tools that do not report what they scanned.
	Files *Files
	// Unanalysed are the files the tool skipped or failed on, relative to
	// the code root: the job fixes no vulnerability in them (F-011).
	Unanalysed []string
	// FlowsIncomplete: values were not followed between files, so what needs
	// it may be missing. The files affected are in Unanalysed.
	FlowsIncomplete bool
	// Routes are those of the code, or nil if it was not read.
	Routes *Routes
	// Manifests and DatabaseUpdatedAt are set by dependency scans.
	Manifests         *int
	DatabaseUpdatedAt *time.Time
	// Dynamic is set by dynamic scans.
	Dynamic *Dynamic
}

// Dynamic is what a dynamic scan says besides its findings.
type Dynamic struct {
	// Partial is the reason why the job ended early, as in a job that
	// failed. Only JobFailTimeout and JobFailSession keep its findings, and
	// fix no vulnerability with them.
	Partial string
	// SignIn is why it could not sign in: there are no findings then. Session
	// is how the session ended.
	SignIn  *engine.Result
	Session *engine.Session
	// Unreached is the scope-gateway's reason if the target never answered.
	Unreached string
	// URLs found in the scope.
	URLs int
	// Rules that ran until the end: only they can fix a vulnerability (F-011).
	Rules []string
}

// MemoryTolerant is a Tool with parts that it can do without.
type MemoryTolerant interface {
	// OutOfMemoryOK says that the result is good although a process of the
	// job was killed for lack of memory.
	OutOfMemoryOK(res jobs.Result) bool
}

func survives(t Tool, res jobs.Result) bool {
	m, ok := t.(MemoryTolerant)
	return ok && m.OutOfMemoryOK(res)
}

// Tool is a scan tool's adapter (architecture.md §4). Spec builds the
// sandboxed job; the scheduler adds the hardening, labels and read-only
// mounts. Parse turns the job's result (with the spec it ran) into an
// outcome, and decides which
// exit codes mean success: an error fails the job with tool_error, or
// output_too_large for ErrOutputTooLarge. Tool output is untrusted
// (SEC-15).
type Tool interface {
	Name() string
	Timeout() time.Duration
	Spec(job ToolJob) (jobs.Spec, error)
	Parse(ctx context.Context, job ToolJob, res jobs.Result) (Outcome, error)
}

// Sandbox is what the scheduler needs from the job runner.
type Sandbox interface {
	Run(ctx context.Context, spec jobs.Spec) (jobs.Result, error)
	RemoveJobs(ctx context.Context, key, value string) (int, error)
	Cleanup(ctx context.Context, kind string, olderThan time.Duration) (int, error)
}

// SchedulerConfig holds the worker side's settings.
type SchedulerConfig struct {
	// Concurrency bounds the tool jobs running at once.
	Concurrency int
	// After are the tools of the code whose jobs those of the target of the same
	// scan wait for, for a scheduler of targets (F-009).
	After []string
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Scheduler claims tool jobs and runs them in the sandbox.
type Scheduler struct {
	pool    *pgxpool.Pool
	sandbox Sandbox
	// access is set for scans of targets, and nil for those of code. box reads
	// the credentials of their test users.
	access Access
	box    *secrets.Box
	tools  map[string]Tool
	names  []string
	lease  time.Duration
	cfg    SchedulerConfig
	logger *slog.Logger
	now    func() time.Time
	// poll is how often the queue is checked, retryAfter the back-off
	// after an outage, watchEvery how often a running job checks that its
	// claim still holds (it was not cancelled).
	poll       time.Duration
	retryAfter time.Duration
	watchEvery time.Duration
	// One error log per streak of Docker outages or refusals.
	dockerDown atomic.Bool
	// own has the jobs of targets that this scheduler is running.
	own     sync.Map
	refused atomic.Bool
}

// NewScheduler returns a scheduler for the given tools.
func NewScheduler(pool *pgxpool.Pool, sandbox Sandbox, tools []Tool, cfg SchedulerConfig, logger *slog.Logger) (*Scheduler, error) {
	s := &Scheduler{
		pool: pool, sandbox: sandbox, tools: make(map[string]Tool, len(tools)), cfg: cfg, logger: logger,
		now: time.Now, poll: 2 * time.Second, retryAfter: time.Minute, watchEvery: 5 * time.Second,
	}
	var longest time.Duration
	for _, t := range tools {
		name := t.Name()
		// The name is also the job kind: it must not be extraction's, whose
		// containers are cleaned up against another timeout.
		if !toolName.MatchString(name) || name == "extract" {
			return nil, fmt.Errorf("invalid tool name %q", name)
		}
		if _, dup := s.tools[name]; dup {
			return nil, fmt.Errorf("tool %q registered twice", name)
		}
		if t.Timeout() <= 0 {
			return nil, fmt.Errorf("tool %q has no timeout", name)
		}
		s.tools[name] = t
		s.names = append(s.names, name)
		longest = max(longest, t.Timeout())
	}
	s.lease = longest + leaseMargin
	return s, nil
}

// Tools lists the registered tools' names.
func (s *Scheduler) Tools() []string { return s.names }

// Run runs tool jobs until ctx is cancelled, at most cfg.Concurrency at a
// time, then waits for the jobs in progress to stop. With no tools it
// only waits.
func (s *Scheduler) Run(ctx context.Context) {
	if len(s.tools) == 0 {
		<-ctx.Done()
		return
	}
	slots := make(chan struct{}, max(s.cfg.Concurrency, 1))
	var wg sync.WaitGroup
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	var hold time.Time
	for {
	fill:
		for time.Now().After(hold) {
			select {
			case slots <- struct{}{}:
			default:
				break fill
			}
			job, ok, err := s.Claim(ctx)
			if err != nil && ctx.Err() == nil {
				s.logger.ErrorContext(ctx, "claim a scan job", "error", err)
				if s.access != nil {
					// Other workers could not say that their jobs go on either.
					hold = time.Now().Add(2 * s.watchEvery)
				}
			}
			if !ok || err != nil {
				<-slots
				break
			}
			wg.Go(func() {
				defer func() { <-slots }()
				s.Process(ctx, job)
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

// Claim takes the oldest job the scheduler can run, if any, and marks it
// and its scan running.
func (s *Scheduler) Claim(ctx context.Context) (ToolJob, bool, error) {
	if len(s.names) == 0 {
		return ToolJob{}, false, nil
	}
	var job ToolJob
	found := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		now := s.now()
		find := s.findCodeJob
		if s.access != nil {
			find = s.findTargetJob
		}
		var err error
		job, err = find(ctx, q, now)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.StartScanJob(ctx, sqlc.StartScanJobParams{ID: job.ID, Now: now}); err != nil {
			return err
		}
		if err := q.StartScan(ctx, sqlc.StartScanParams{ID: job.ScanID, Now: now}); err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return ToolJob{}, false, err
	}
	return job, found, nil
}

func (s *Scheduler) findCodeJob(ctx context.Context, q *sqlc.Queries, now time.Time) (ToolJob, error) {
	row, err := q.FindScanJob(ctx, sqlc.FindScanJobParams{Tools: s.names, Now: now, LeaseExpiredBefore: now.Add(-s.lease)})
	if err != nil {
		return ToolJob{}, err
	}
	job := ToolJob{
		ID: row.ID, ScanID: row.ScanID, ProjectID: row.ProjectID, UploadID: *row.UploadID, Tool: row.Tool,
		CodeVolume: docker.CodeVolumeName(*row.UploadID), StartedAt: now,
	}
	if row.RootDir != nil {
		job.RootDir = *row.RootDir
	}
	return job, nil
}

// spec is the tool's job with what the scheduler enforces: the tool's
// kind and the scan job label, and read-only mounts (F-003: tools receive
// the code read-only).
func (s *Scheduler) spec(t Tool, job ToolJob) (jobs.Spec, error) {
	spec, err := t.Spec(job)
	if err != nil {
		return jobs.Spec{}, err
	}
	spec.Kind = t.Name()
	labels := make(map[string]string, len(spec.Labels)+1)
	for k, v := range spec.Labels {
		labels[k] = v
	}
	labels[docker.LabelScanJob] = job.ID.String()
	spec.Labels = labels
	mounts := make([]jobs.Mount, len(spec.Mounts))
	for i, m := range spec.Mounts {
		m.ReadOnly = true
		mounts[i] = m
	}
	spec.Mounts = mounts
	if spec.Limits.Timeout <= 0 || spec.Limits.Timeout > t.Timeout() {
		spec.Limits.Timeout = t.Timeout()
	}
	return spec, nil
}

// Process runs one claimed job and records the outcome.
func (s *Scheduler) Process(ctx context.Context, job ToolJob) {
	log := s.logger.With("scan_id", job.ScanID, "job_id", job.ID, "tool", job.Tool, "project_id", job.ProjectID)
	t, ok := s.tools[job.Tool]
	if !ok {
		log.ErrorContext(ctx, "claimed a job for a tool that is not registered")
		s.requeue(ctx, log, job, s.now().Add(s.retryAfter))
		return
	}
	// This claim owns the job: any container still around for it was left
	// by a worker that stopped.
	n, err := s.sandbox.RemoveJobs(ctx, docker.LabelScanJob, job.ID.String())
	if err != nil {
		s.retry(ctx, log, job, err)
		return
	}
	if n > 0 {
		log.WarnContext(ctx, "removed containers left by an earlier claim", "count", n)
	}

	if job.Target != nil {
		s.own.Store(job.ID, true)
		defer s.own.Delete(job.ID)
		s.processTarget(ctx, log, t, job)
		return
	}
	res, voided, err := s.run(ctx, t, job)
	if voided {
		log.InfoContext(ctx, "scan job stopped: its scan was cancelled or its claim taken over")
		return
	}
	if err != nil {
		s.retry(ctx, log, job, err)
		return
	}
	s.reachable(ctx, log)
	out, reason := s.outcome(ctx, log, t, job, res)
	s.finish(ctx, log, job, result{reason: reason, out: out})
}

// reachable notes that Docker ran a job.
func (s *Scheduler) reachable(ctx context.Context, log *slog.Logger) {
	if s.dockerDown.Swap(false) {
		log.InfoContext(ctx, "docker is reachable again")
	}
	s.refused.Store(false)
}

// outcome reads what a job that ran produced, or gives the reason why it
// failed.
func (s *Scheduler) outcome(ctx context.Context, log *slog.Logger, t Tool, job ToolJob, res jobs.Result) (*Outcome, string) {
	stderr := string(res.Stderr[:min(len(res.Stderr), maxLoggedStderr)])
	if job.Target != nil && job.Target.SignIn != nil {
		// Hidden before it is cut: half a credential would not be found.
		stderr = engine.Cut(job.Target.SignIn.Hide.Hide(string(res.Stderr)), maxLoggedStderr)
	}

	switch {
	case res.TimedOut:
		log.WarnContext(ctx, "scan job timed out", "stderr", stderr)
		return nil, JobFailTimeout
	case res.OOMKilled && (job.Target == nil || res.ExitCode != 0) && !survives(t, res):
		log.WarnContext(ctx, "scan job ran out of memory", "stderr", stderr)
		return nil, JobFailOutOfMemory
	case res.StdoutTruncated:
		log.WarnContext(ctx, "scan job output is over the size limit", "stderr", stderr)
		return nil, JobFailOutputTooLarge
	}
	out, err := t.Parse(ctx, job, res)
	switch {
	case errors.Is(err, ErrOutputTooLarge):
		log.WarnContext(ctx, "scan job output is over the size limit", "error", err, "stderr", stderr)
		return nil, JobFailOutputTooLarge
	case err != nil && res.OOMKilled:
		// Docker says it when any process of the job is killed, such as one
		// of its browsers. The job may have ended well without it.
		log.WarnContext(ctx, "scan job ran out of memory", "error", err, "stderr", stderr)
		return nil, JobFailOutOfMemory
	case err != nil:
		log.ErrorContext(ctx, "scan job failed", "exit_code", res.ExitCode, "error", err, "stderr", stderr)
		return nil, JobFailToolError
	case len(out.Findings) > MaxFindings:
		log.WarnContext(ctx, "scan job has too many findings", "findings", len(out.Findings))
		return nil, JobFailOutputTooLarge
	}
	if err := CheckOutcome(out); err != nil {
		// The adapter let through something the database would refuse:
		// a bug, so the job fails instead of retrying forever.
		log.ErrorContext(ctx, "scan tool adapter produced an invalid outcome", "error", err)
		return nil, JobFailToolError
	}
	log.DebugContext(ctx, "scan job output", "stderr", stderr)
	return &out, ""
}

// run runs the job while watching its claim: when the scan is cancelled
// (or the claim taken over) the job's context is cancelled, so the runner
// kills and removes the container. voided reports that.
func (s *Scheduler) run(ctx context.Context, t Tool, job ToolJob) (jobs.Result, bool, error) {
	spec, err := s.spec(t, job)
	if err != nil {
		return jobs.Result{}, false, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var voided atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(s.watchEvery)
		defer ticker.Stop()
		q := sqlc.New(s.pool)
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
			}
			held, err := q.ScanJobClaimed(runCtx, sqlc.ScanJobClaimedParams{ID: job.ID, StartedAt: job.StartedAt})
			if err == nil && !held {
				voided.Store(true)
				cancel()
				return
			}
		}
	})
	res, err := s.sandbox.Run(runCtx, spec)
	res.Spec = spec
	if spec.DiscardStderr {
		res.Stderr = nil
	}
	cancel()
	wg.Wait()
	if voided.Load() && ctx.Err() == nil {
		return jobs.Result{}, true, nil
	}
	return res, false, err
}

// outcomeCtx records an outcome even while the worker shuts down.
func outcomeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), outcomeTimeout)
}

func (s *Scheduler) fail(ctx context.Context, log *slog.Logger, job ToolJob, reason string) {
	s.finish(ctx, log, job, result{reason: reason})
}

// result is what finish records.
type result struct {
	// reason is why the job failed, or empty.
	reason string
	// out is nil if the job failed, unless its findings are kept.
	out *Outcome
	// access is what the job did through the scope-gateway, if it had one.
	access *gateway.State
	// session is how the one of a gray box scan ended, if it is known, and
	// signIn why it could not sign in.
	session *engine.Session
	signIn  *engine.Result
}

// finish records the job's outcome, and returns false if its claim is gone.
func (s *Scheduler) finish(ctx context.Context, log *slog.Logger, job ToolJob, r result) bool {
	recorded, err := s.record(ctx, log, job, r)
	if err != nil {
		log.ErrorContext(ctx, "record scan job outcome", "error", err)
		if job.Target != nil {
			return s.recordLater(ctx, log, job, r, err)
		}
		return true // nothing says that the claim is gone
	}
	return recorded
}

// record records the job's outcome while the claim holds and settles the
// scan if this was its last job. The scan is locked first, so two jobs of
// one scan finishing at once cannot both leave it running. A done job's
// findings are stored and grouped into the project's vulnerabilities in the
// same transaction: a job whose claim was cancelled or taken over changes
// nothing, and then record returns false.
func (s *Scheduler) record(ctx context.Context, log *slog.Logger, job ToolJob, r result) (bool, error) {
	out, status := r.out, "done"
	var reason *string
	if r.reason != "" {
		status, reason = "failed", &r.reason
	}
	timeout := outcomeTimeout
	if out != nil {
		// Not by its own findings: it may fix as many as an older scan had.
		timeout += MaxFindings * findingTimeout
	}
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	var recorded, settled bool
	session, err := stored(r.session)
	if err != nil {
		return false, err
	}
	signIn, err := stored(r.signIn)
	if err != nil {
		return false, err
	}
	var findings *int32
	var files Files
	var changes vulns.Changes
	if out != nil {
		findings = new(int32(len(out.Findings))) //nolint:gosec // bounded by MaxFindings
		if out.Files != nil {
			files = *out.Files
		}
	}
	err = pgx.BeginFunc(octx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if _, err := q.LockScanByID(octx, job.ScanID); err != nil {
			return err
		}
		now := s.now()
		params := sqlc.FinishScanJobParams{
			ID: job.ID, StartedAt: job.StartedAt, Status: status, FailReason: reason, Findings: findings, Now: now,
			Session: session, SignIn: signIn,
		}
		if out != nil && out.Files != nil {
			params.FilesScanned = new(int32(files.Scanned)) //nolint:gosec // checked by CheckOutcome
			params.FilesSkipped = new(int32(files.Skipped)) //nolint:gosec // checked by CheckOutcome
			params.FilesErrored = new(int32(files.Errored)) //nolint:gosec // checked by CheckOutcome
		}
		if out != nil {
			params.FlowsIncomplete = out.FlowsIncomplete
			if r := out.Routes; r != nil {
				params.RoutesTotal, params.RoutesResolved = new(int32(r.Total)), new(int32(r.Resolved)) //nolint:gosec // checked by CheckOutcome
				params.RoutesPartial = r.Partial
			}
			if out.Manifests != nil {
				params.Manifests = new(int32(*out.Manifests)) //nolint:gosec // checked by CheckOutcome
			}
			params.DatabaseUpdatedAt = out.DatabaseUpdatedAt
			if out.Dynamic != nil {
				params.Partial = r.reason != ""
				params.Urls = new(int32(out.Dynamic.URLs)) //nolint:gosec // bounded by the adapter
			}
		}
		n, err := q.FinishScanJob(octx, params)
		if err != nil || n == 0 {
			return err
		}
		if r.access != nil {
			if err := storeAccess(octx, q, job, *r.access); err != nil {
				return err
			}
		}
		if out != nil && len(out.Findings) > 0 {
			if err := findingRows(job, out.Findings, now).insert(octx, q); err != nil {
				return err
			}
		}
		if out != nil && out.Routes != nil {
			if err := storeRoutes(octx, q, job.ScanID, out.Routes.List); err != nil {
				return err
			}
		}
		if out != nil && job.Target == nil {
			for _, hide := range []func(context.Context, uuid.UUID) (int64, error){q.HideSecretLines, q.HideSecretSteps, q.HideSecretRoutes} {
				if _, err := hide(octx, job.ScanID); err != nil {
					return err
				}
			}
		}
		if out != nil {
			changes, err = vulns.Group(octx, q, vulns.Job{
				ID: job.ID, ScanID: job.ScanID, ProjectID: job.ProjectID, Tool: job.Tool,
				RootDir: job.RootDir, Unanalysed: out.Unanalysed, Target: job.grouped(r),
			}, now)
			if err != nil {
				return err
			}
		}
		recorded = true
		m, err := q.SettleScan(octx, sqlc.SettleScanParams{ID: job.ScanID, Now: now})
		settled = m > 0
		return err
	})
	switch {
	case err != nil:
		return false, err
	case !recorded:
		log.WarnContext(ctx, "scan job finished after its claim was cancelled or taken over")
	default:
		log.InfoContext(ctx, "scan job finished", "status", status, "reason", reason, "findings", findings,
			"vulnerabilities", changes.Found, "reopened", changes.Reopened, "fixed", changes.Fixed, "scores_ended", changes.Unadjusted, "scan_settled", settled)
	}
	return recorded, nil
}

// stored is v as the database keeps it, or nil.
func stored[T any](v *T) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}

// tables are the rows of some findings.
type tables struct {
	findings []sqlc.InsertFindingsParams
	evidence []sqlc.InsertFindingEvidenceParams
	flow     []sqlc.InsertFindingFlowParams
	params   []sqlc.InsertFindingParamsParams
}

func (t tables) insert(ctx context.Context, q *sqlc.Queries) error {
	if _, err := q.InsertFindings(ctx, t.findings); err != nil {
		return err
	}
	if len(t.evidence) > 0 {
		if _, err := q.InsertFindingEvidence(ctx, t.evidence); err != nil {
			return err
		}
	}
	if len(t.flow) > 0 {
		if _, err := q.InsertFindingFlow(ctx, t.flow); err != nil {
			return err
		}
	}
	if len(t.params) > 0 {
		if _, err := q.InsertFindingParams(ctx, t.params); err != nil {
			return err
		}
	}
	return nil
}

func findingRows(job ToolJob, fs []Finding, now time.Time) tables {
	var out tables
	rows := make([]sqlc.InsertFindingsParams, len(fs))
	items := make([]vulns.Item, len(fs))
	for i, f := range fs {
		items[i] = vulns.Item{
			Category: f.Category, RuleID: f.RuleID, File: f.File, Line: f.StartLine, Col: f.StartCol,
			Snippet: f.Snippet, SecretType: f.SecretType,
		}
		if s := f.SameAs; s != nil {
			items[i].RuleID, items[i].Snippet, items[i].Line, items[i].Col = s.RuleID, s.Snippet, s.Line, s.Col
		}
		if d := f.Dependency; d != nil {
			items[i].Ecosystem, items[i].Package, items[i].InstalledVersion = d.Ecosystem, d.Package, d.InstalledVersion
		}
		if h := f.HTTP; h != nil && job.Target != nil {
			l, _ := scope.Locate(h.URL) // the adapter did
			it := &items[i]
			it.Target, it.Host, it.Path = job.Target.ID.String(), l.HostPort(), l.Path
			it.Method, it.Param, it.Passive = h.Method, h.Param, h.Passive
		}
	}
	fingerprints := vulns.Fingerprints(job.RootDir, items)
	for i, f := range fs {
		cwe := make([]int32, len(f.CWE))
		for j, c := range f.CWE {
			cwe[j] = int32(c) //nolint:gosec // checked by CheckOutcome
		}
		var owasp *string
		if f.OWASP != "" {
			owasp = new(f.OWASP)
		}
		rows[i] = sqlc.InsertFindingsParams{
			ID: uuid.New(), ProjectID: job.ProjectID, ScanID: job.ScanID, ScanJobID: job.ID, Tool: job.Tool,
			ToolVersion: f.ToolVersion, Category: f.Category, RuleID: f.RuleID, Title: f.Title, Description: f.Description,
			Cwe: cwe, Owasp: owasp, Confidence: f.Confidence,
			Cvss31Vector: f.CVSS31Vector, Cvss31Score: f.CVSS31Score, Cvss31Estimated: f.CVSS31Estimated,
			Cvss40Vector: f.CVSS40Vector, Cvss40Score: f.CVSS40Score, Cvss40Estimated: f.CVSS40Estimated,
			Fingerprint: fingerprints[i], CreatedAt: now,
		}
		r := &rows[i]
		if f.File != "" {
			r.FilePath = &f.File
		}
		if f.StartLine != 0 {
			r.StartLine, r.EndLine = new(int32(f.StartLine)), new(int32(f.EndLine)) //nolint:gosec // checked by CheckOutcome
		}
		switch f.Category {
		case CategorySAST:
			r.StartCol, r.EndCol = new(int32(f.StartCol)), new(int32(f.EndCol)) //nolint:gosec // checked by CheckOutcome
			r.Snippet = new(f.Snippet)
			if c := f.Context; c != nil {
				// Not nil, which would be stored as "not known".
				r.ContextBefore, r.ContextAfter = append([]string{}, c.Before...), append([]string{}, c.After...)
			}
			if w := f.Flow; w != nil {
				for j, s := range w.Steps {
					out.flow = append(out.flow, sqlc.InsertFindingFlowParams{
						FindingID: r.ID, Position: int32(j), Kind: s.Kind, FilePath: s.File, Line: int32(s.Line), Code: s.Code, //nolint:gosec // checked by CheckOutcome
					})
				}
				for j, p := range w.Params {
					out.params = append(out.params, sqlc.InsertFindingParamsParams{FindingID: r.ID, Position: int32(j), Name: p.Name, Place: p.Place}) //nolint:gosec // checked by CheckOutcome
				}
			}
		case CategorySCA:
			d := *f.Dependency
			r.Package, r.InstalledVersion, r.Ecosystem = &d.Package, &d.InstalledVersion, &d.Ecosystem
			if d.FixedVersion != "" {
				r.FixedVersion = &d.FixedVersion
			}
		case CategorySecrets:
			r.SecretType = new(f.SecretType)
		case CategoryDAST:
			h := *f.HTTP
			r.HttpMethod, r.Url = &h.Method, &h.URL
			if h.Param != "" {
				r.Param = &h.Param
			}
			out.evidence = append(out.evidence, sqlc.InsertFindingEvidenceParams{
				FindingID: r.ID, Evidence: h.Evidence,
				Request: h.Request.Text, RequestCut: h.Request.Cut, RequestBinaryType: h.Request.BinaryType, RequestBinarySize: h.Request.BinarySize,
				Response: h.Response.Text, ResponseCut: h.Response.Cut, ResponseBinaryType: h.Response.BinaryType, ResponseBinarySize: h.Response.BinarySize,
				Urls: h.URLs, UrlsTotal: int32(h.URLTotal), //nolint:gosec // checked by CheckOutcome
				SessionLost: h.Unsure,
			})
		}
	}
	out.findings = rows
	return out
}

// retry puts the job back after a failure outside the tool: Docker or the
// proxy unreachable or refusing the job (a configuration problem), or the
// worker shutting down. The job does not fail: none of these is the
// tool's doing. Any other error (the job could not even be built, e.g. an
// adapter without limits) would repeat forever: the job fails instead.
func (s *Scheduler) retry(ctx context.Context, log *slog.Logger, job ToolJob, err error) {
	switch {
	case ctx.Err() != nil:
		s.requeue(ctx, log, job, s.now())
		return
	case errors.Is(err, ErrNotReady):
		log.WarnContext(ctx, "scan job waits for something its tool needs", "error", err)
	case errors.Is(err, jobs.ErrRefused):
		if !s.refused.Swap(true) {
			log.ErrorContext(ctx, "docker refused the scan job: check that the tool's image exists and that its limits fit the proxy's DOCKER_PROXY_MAX_*; the job retries", "error", err)
		} else {
			log.DebugContext(ctx, "docker still refuses the scan job", "error", err)
		}
	case errors.Is(err, jobs.ErrDocker):
		if !s.dockerDown.Swap(true) {
			log.ErrorContext(ctx, "docker is unreachable or failing; scan jobs retry", "error", err)
		} else {
			log.DebugContext(ctx, "docker is still unreachable or failing", "error", err)
		}
	default:
		log.ErrorContext(ctx, "scan job could not run", "error", err)
		s.fail(ctx, log, job, JobFailToolError)
		return
	}
	s.requeue(ctx, log, job, s.now().Add(s.retryAfter))
}

func (s *Scheduler) requeue(ctx context.Context, log *slog.Logger, job ToolJob, after time.Time) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	_, err := sqlc.New(s.pool).RequeueScanJob(octx, sqlc.RequeueScanJobParams{ID: job.ID, StartedAt: job.StartedAt, After: after})
	if err != nil {
		log.ErrorContext(ctx, "requeue scan job; the lease expires instead", "error", err)
	}
}

// Sweep removes tool containers left by a worker that stopped mid-job,
// each tool against its own timeout.
func (s *Scheduler) Sweep(ctx context.Context) (int, error) {
	removed := 0
	var errs []error
	for _, name := range s.names {
		n, err := s.sandbox.Cleanup(ctx, name, s.tools[name].Timeout()+leaseMargin)
		removed += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}
