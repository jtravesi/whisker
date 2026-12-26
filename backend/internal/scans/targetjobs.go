package scans

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
	"github.com/jtravesi/whisker/backend/internal/vulns"
)

const (
	// unseenFor is how long the worker of a job of a target may say nothing
	// before the job starts again. Their limit is of hours, so it is not the
	// lease that code jobs have.
	unseenFor = 2 * time.Minute
	// gatewayTimeout bounds each request to the scope-gateway.
	gatewayTimeout = 5 * time.Second
	// closeTries: without what the gateway recorded, the scan starts again.
	closeTries = 3
	// recordFor is how long to try to record the outcome of a scan. The
	// alternative is to scan the target, and attack it, again.
	recordFor = 15 * time.Minute
)

// Access is what the scheduler needs from the scope-gateway.
type Access interface {
	Open(ctx context.Context, id uuid.UUID, scan gateway.Scan) ([]byte, error)
	State(ctx context.Context, id uuid.UUID) (gateway.State, error)
	Close(ctx context.Context, id uuid.UUID) (gateway.State, error)
}

// Progress is how a running job of a target goes.
type Progress struct {
	// Phase is signing_in, crawling, passive or active.
	Phase string
	// URLs found so far.
	URLs int
	// Session is the one of a gray box scan, once it says something of it.
	Session *engine.Session
}

// Watched is a Tool that says how its job goes, from the last lines that it
// wrote.
type Watched interface {
	Progress(stdout []byte) (Progress, bool)
}

// SignsIn is a Tool that can sign in to a target. Codes are the numbers of the
// one-time codes that its output says that it used.
type SignsIn interface {
	Codes(stdout []byte) []int64
}

// NewTargetScheduler returns a scheduler for tools that scan targets through
// the scope-gateway. It has its own queue, so that scans of hours do not hold
// up those of code. box reads the credentials of the test users.
func NewTargetScheduler(pool *pgxpool.Pool, sandbox Sandbox, access Access, box *secrets.Box, tools []Tool, cfg SchedulerConfig, logger *slog.Logger) (*Scheduler, error) {
	if access == nil || box == nil {
		return nil, errors.New("a scheduler of targets needs the scope-gateway and the key of the credentials")
	}
	s, err := NewScheduler(pool, sandbox, tools, cfg, logger)
	if err != nil {
		return nil, err
	}
	s.access, s.box = access, box
	return s, nil
}

// findTargetJob is the part of Claim that looks for a job of a target.
func (s *Scheduler) findTargetJob(ctx context.Context, q *sqlc.Queries, now time.Time) (ToolJob, error) {
	own := []uuid.UUID{}
	s.own.Range(func(id, _ any) bool {
		own = append(own, id.(uuid.UUID))
		return true
	})
	row, err := q.FindTargetScanJob(ctx, sqlc.FindTargetScanJobParams{
		Tools: s.names, Now: now, UnseenSince: now.Add(-unseenFor), Own: own, After: append([]string{}, s.cfg.After...),
	})
	if err != nil {
		return ToolJob{}, err
	}
	t, err := targetCopy(row.TargetID, row.Target)
	if err != nil {
		return ToolJob{}, err
	}
	return ToolJob{
		ID: row.ID, ScanID: row.ScanID, ProjectID: row.ProjectID, Tool: row.Tool, StartedAt: now,
		Target: &Target{
			ID: t.ID, StartURL: t.StartURL, Scope: t.Scope, Full: row.Intensity == IntensityFull,
			RequestsPerSecond: t.MaxRequestsPerSec, AcceptInvalidCerts: t.AcceptInvalidCerts, LaunchedBy: row.LaunchedBy,
			TestUser: row.TestUserID, SignInRequests: t.SignInRequests,
		},
	}, nil
}

// signIn reads who the job signs in as, if it does. Nobody can change
// the test user since the scan was launched, but its certificate may expire and
// the key of whisker change.
func (s *Scheduler) signIn(ctx context.Context, t *Target) error {
	if t.TestUser == nil {
		return nil
	}
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		u, err := testusers.Load(ctx, q, s.box, t.ID, *t.TestUser, s.now())
		if err != nil {
			return err
		}
		if err := u.Ready(t.StartURL, t.Scope, s.now()); err != nil {
			return err
		}
		if t.account, err = testusers.Open(ctx, q, s.box, u); err != nil {
			return err
		}
		t.SignIn = &SignIn{Config: t.account.Config(t.StartURL, t.Scope), Hide: t.account.Hider(nil)}
		return nil
	})
}

// cannotSignIn ends a job that sent no request, and says why.
func (s *Scheduler) cannotSignIn(ctx context.Context, log *slog.Logger, job ToolJob, err error) {
	why := map[error]engine.Reason{testusers.ErrExpired: ReasonExpired, testusers.ErrUnreadable: ReasonUnreadable}
	for e, reason := range why {
		if errors.Is(err, e) {
			log.WarnContext(ctx, "scan job failed: its test user cannot sign in", "error", err)
			s.finish(ctx, log, job, result{reason: JobFailSignIn, signIn: &engine.Result{Status: engine.Failed, Reason: reason}})
			return
		}
	}
	if errors.Is(err, testusers.ErrNotFound) || errors.Is(err, testusers.ErrOutdated) {
		log.ErrorContext(ctx, "the test user of a scan changed since it was launched", "error", err)
		s.fail(ctx, log, job, JobFailToolError)
		return
	}
	s.waitForGateway(ctx, log, job, "read the test user", err)
}

// permission is what the scope-gateway lets the job do: the scope as it was
// when the scan was launched, and the addresses that are approved now.
func (s *Scheduler) permission(ctx context.Context, job ToolJob) (gateway.Scan, error) {
	q, t := sqlc.New(s.pool), job.Target
	out := gateway.Scan{
		Target: t.ID, Mode: gateway.Passive, Scope: t.Scope, RequestsPerSecond: t.RequestsPerSecond,
		AcceptInvalidCertificates: t.AcceptInvalidCerts, Approved: []gateway.Approval{}, Start: t.StartURL,
	}
	if t.Full {
		out.Mode = gateway.Full
	}
	rows, err := q.ListApprovedAddresses(ctx, t.ID)
	if err != nil {
		return gateway.Scan{}, err
	}
	for _, r := range rows {
		// The target may have hosts now that the scan does not.
		h := scope.Host{Name: r.Host, Port: int(r.Port)}
		if slices.Contains(t.Scope.Hosts, h) && !r.SignInOnly || slices.Contains(t.Scope.SignIn, h) {
			out.Approved = append(out.Approved, gateway.Approval{Host: h, Address: r.Address.Unmap()})
		}
	}
	missing, err := q.ListMissingTargetVulnerabilities(ctx, sqlc.ListMissingTargetVulnerabilitiesParams{
		ProjectID: job.ProjectID, Tool: job.Tool, TargetID: t.ID, TestUserID: t.TestUser, ScanID: job.ScanID,
	})
	if err != nil {
		return gateway.Scan{}, err
	}
	urls := make([][]string, len(missing))
	for i, v := range missing {
		urls[i] = v.Urls
	}
	out.Pages = pages(urls, gateway.MaxPages)
	if t.SignIn == nil {
		return out, nil
	}
	if !t.Full {
		out.Needed = t.SignInRequests
	}
	return out, t.account.Allow(&out)
}

// pages names the pages of the vulnerabilities whose URLs are given, at most
// limit. If they do not fit, every vulnerability has its first ones.
func pages(urls [][]string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	for i, more := 0, true; more; i++ {
		more = false
		for _, list := range urls {
			if i >= len(list) {
				continue
			}
			more = true
			l, ok := scope.Locate(list[i])
			if !ok || seen[l.PageID()] {
				continue
			}
			if len(out) == limit {
				return out
			}
			seen[l.PageID()] = true
			out = append(out, l.PageID())
		}
	}
	return out
}

// processTarget runs one claimed job of a target: it opens its access in the
// scope-gateway, runs the tool, ends the access and records the outcome.
func (s *Scheduler) processTarget(ctx context.Context, log *slog.Logger, t Tool, job ToolJob) {
	job.Target.Access = uuid.New() // one for each run
	log = log.With("target_id", job.Target.ID, "access", job.Target.Access)
	defer s.release(ctx, log, job)
	if err := s.signIn(ctx, job.Target); err != nil {
		s.cannotSignIn(ctx, log, job, err)
		return
	}
	scan, err := s.permission(ctx, job)
	if err != nil {
		s.waitForGateway(ctx, log, job, "read what the scan may reach", err)
		return
	}
	octx, cancel := context.WithTimeout(ctx, gatewayTimeout)
	_, err = s.access.Open(octx, job.Target.Access, scan)
	cancel()
	if errors.Is(err, gateway.ErrInvalidScan) {
		log.ErrorContext(ctx, "the scope-gateway refused the scope of a scan", "error", err)
		s.fail(ctx, log, job, JobFailToolError)
		return
	}
	if err != nil {
		s.waitForGateway(ctx, log, job, "open the access of a scan", err)
		return
	}

	run := s.runTarget(ctx, log, t, job)
	final, closed := s.closeAccess(ctx, log, job)
	if !closed && run.state != nil {
		final = *run.state
	}
	if job.Target.SignIn != nil {
		used := s.usedCodes(t, job, run)
		s.saveCodes(ctx, log, job, used)
		job.Target.SignIn.Hide = job.Target.account.Hider(used)
		final = hidden(final, job.Target.SignIn.Hide)
	}
	if run.voided {
		log.InfoContext(ctx, "scan job stopped: its scan was cancelled or its claim taken over")
		s.keepFigures(ctx, log, job, final)
		return
	}
	if notAllowed(final) {
		s.askForAddresses(ctx, log, job, final)
		s.end(ctx, log, job, result{reason: JobFailAddress, access: &final})
		return
	}
	if run.err != nil && !run.lost {
		s.retry(ctx, log, job, run.err)
		return
	}
	if run.lost || !closed {
		s.waitForGateway(ctx, log, job, "follow the access of a scan", errors.New("the scope-gateway ended it, or does not answer"))
		return
	}
	s.reachable(ctx, log)
	r := result{access: &final}
	r.out, r.reason = s.outcome(ctx, log, t, job, run.res)
	if r.reason == "" {
		if r.out.Dynamic != nil {
			r.session = r.out.Dynamic.Session
		}
		switch d := r.out.Dynamic; {
		case d == nil:
			log.ErrorContext(ctx, "scan tool adapter did not say how a scan of a target went")
			r.out, r.reason = nil, JobFailToolError
		case d.Unreached != "":
			why := startProblem(job.Target.StartURL, final)
			if why == gateway.ReasonGateway {
				s.waitForGateway(ctx, log, job, "scan a target", errors.New("the scope-gateway does not know whisker's networks yet"))
				return
			}
			log.WarnContext(ctx, "the target did not answer", "reason", string(why))
			r.out, r.reason = nil, JobFailUnreachable
			if why == gateway.ReasonCertificate {
				r.reason = JobFailCertificate
			}
		case d.SignIn != nil:
			if blockedByNetworks(final) {
				s.waitForGateway(ctx, log, job, "sign in to a target", errors.New("the scope-gateway does not know whisker's networks yet"))
				return
			}
			// A person may add it to the scope, so the gateway has to say it too.
			if h := d.SignIn.Host; h != nil && !final.HostBlocked(*h) {
				d.SignIn.Host = nil
			}
			log.WarnContext(ctx, "the scan could not sign in", "reason", string(d.SignIn.Reason), "step", string(d.SignIn.Step))
			r.out, r.reason, r.signIn = nil, JobFailSignIn, d.SignIn
		case d.Partial == JobFailTimeout, d.Partial == JobFailSession:
			// The only failures that keep their findings.
			r.reason = d.Partial
		case d.Partial != "":
			r.out, r.reason = nil, d.Partial
		}
	}
	s.end(ctx, log, job, r)
}

// blockedByNetworks says whether the gateway let nothing through because it
// does not know yet which networks are whisker's.
func blockedByNetworks(st gateway.State) bool {
	return slices.ContainsFunc(st.Problems, func(p gateway.Problem) bool { return p.Reason == gateway.ReasonGateway })
}

// hidden is what the gateway recorded without the credentials that the target
// put in its addresses.
func hidden(st gateway.State, hide *signin.Hider) gateway.State {
	st.Blocked = slices.Clone(st.Blocked)
	for i := range st.Blocked {
		st.Blocked[i].Method, st.Blocked[i].URL = hide.Hide(st.Blocked[i].Method), hide.Hide(st.Blocked[i].URL)
	}
	return st
}

// usedCodes are the numbers of the one-time codes that a run used.
func (s *Scheduler) usedCodes(t Tool, job ToolJob, run targetRun) []int64 {
	totp := job.Target.account.Settings.TOTP
	if totp == nil {
		return nil
	}
	used := slices.Clone(run.codes)
	if c, ok := t.(SignsIn); ok {
		used = append(used, c.Codes(run.res.Stdout)...)
	}
	if run.err != nil {
		// Its last lines are lost: it may have just used the code of now.
		used = append(used, totp.Counter(s.now()))
	}
	return job.Target.account.Codes(used, job.StartedAt, s.now())
}

func (s *Scheduler) saveCodes(ctx context.Context, log *slog.Logger, job ToolJob, used []int64) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	if err := job.Target.account.SaveCodes(octx, sqlc.New(s.pool), used); err != nil {
		log.ErrorContext(ctx, "store the number of a one-time code", "error", err)
	}
}

// end records the outcome of a job of a target, or only what its access did
// if the scan was cancelled just before.
func (s *Scheduler) end(ctx context.Context, log *slog.Logger, job ToolJob, r result) {
	if !s.finish(ctx, log, job, r) {
		s.keepFigures(ctx, log, job, *r.access)
	}
}

// recordLater goes on trying to record the outcome of a job of a target after
// an error of the database, and keeps the claim meanwhile. An outcome that the
// database does not take makes the job fail. It returns what finish does.
func (s *Scheduler) recordLater(ctx context.Context, log *slog.Logger, job ToolJob, r result, err error) bool {
	q := sqlc.New(s.pool)
	for deadline := time.Now().Add(recordFor); !refusedData(err) && time.Now().Before(deadline); {
		select {
		case <-ctx.Done(): // the worker is stopping, so the scan starts again
			return true
		case <-time.After(s.watchEvery):
		}
		kctx, cancel := context.WithTimeout(ctx, gatewayTimeout)
		_, err = q.KeepScanJob(kctx, sqlc.KeepScanJobParams{ID: job.ID, StartedAt: job.StartedAt, Now: s.now()})
		cancel()
		if err != nil {
			continue
		}
		var recorded bool
		if recorded, err = s.record(ctx, log, job, r); err == nil {
			return recorded
		}
	}
	log.ErrorContext(ctx, "the outcome of a scan is lost: the database did not take it", "error", err)
	recorded, err := s.record(ctx, log, job, result{reason: JobFailToolError})
	return recorded || err != nil
}

// refusedData says whether the database would refuse the same data again.
func refusedData(err error) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23"))
}

// waitForGateway puts the job back for a while.
func (s *Scheduler) waitForGateway(ctx context.Context, log *slog.Logger, job ToolJob, what string, err error) {
	if ctx.Err() != nil { // the worker is stopping
		s.requeue(ctx, log, job, s.now())
		return
	}
	log.WarnContext(ctx, "scan job goes back to the queue: could not "+what, "error", err)
	s.requeue(ctx, log, job, s.now().Add(s.retryAfter))
}

// targetRun is how a run in the sandbox ended.
type targetRun struct {
	res jobs.Result
	err error
	// voided: the scan was cancelled or another worker has the job. lost: the
	// gateway ended the access, or stopped answering.
	voided, lost bool
	// state is the last one that the gateway gave while the job ran.
	state *gateway.State
	// codes are the numbers of the one-time codes that were saved meanwhile.
	codes []int64
}

// runTarget runs the job while it says that the job goes on, keeps the access
// open, and saves how it goes. It stops the job when its claim is gone, when
// its access ends, or when the target has an address that is not approved.
func (s *Scheduler) runTarget(ctx context.Context, log *slog.Logger, t Tool, job ToolJob) targetRun {
	spec, err := s.spec(t, job)
	if err != nil {
		return targetRun{err: err}
	}
	var progress atomic.Pointer[Progress]
	var session atomic.Pointer[engine.Session]
	var codes []int64
	if w, ok := t.(Watched); ok {
		spec.WatchEvery = s.watchEvery
		spec.Watch = func(stdout []byte) {
			if p, ok := w.Progress(stdout); ok {
				progress.Store(&p)
				if p.Session != nil {
					session.Store(p.Session)
				}
			}
			c, ok := t.(SignsIn)
			if !ok || job.Target.SignIn == nil {
				return
			}
			// Before the job ends: the worker may not get that far.
			used := slices.DeleteFunc(job.Target.account.Codes(c.Codes(stdout), job.StartedAt, s.now()), func(n int64) bool { return slices.Contains(codes, n) })
			if len(used) > 0 {
				s.saveCodes(ctx, log, job, used)
				codes = append(codes, used...)
			}
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	q := sqlc.New(s.pool)
	var voided, lost atomic.Bool
	var state atomic.Pointer[gateway.State]
	// Apart, so that a gateway that does not answer delays no cancellation.
	var wg sync.WaitGroup
	wg.Go(func() {
		s.every(runCtx, func(ctx context.Context) bool {
			n, err := q.KeepScanJob(ctx, sqlc.KeepScanJobParams{ID: job.ID, StartedAt: job.StartedAt, Now: s.now()})
			if err != nil || n > 0 {
				return true
			}
			voided.Store(true)
			cancel()
			// Now, and not when the container is gone: this stops the traffic.
			s.closeAccess(runCtx, log, job)
			return false
		})
	})
	wg.Go(func() {
		last := time.Now()
		s.every(runCtx, func(ctx context.Context) bool {
			st, err := s.access.State(ctx, job.Target.Access)
			switch {
			case runCtx.Err() != nil:
				return false
			case errors.Is(err, gateway.ErrScanNotOpen), err != nil && time.Since(last) > gateway.Lease:
				lost.Store(true)
				cancel()
				return false
			case err != nil:
				log.DebugContext(ctx, "ask the scope-gateway about a scan", "error", err)
				return true
			}
			last = time.Now()
			state.Store(&st)
			if notAllowed(st) {
				cancel()
				return false
			}
			params := sqlc.SetScanJobProgressParams{ID: job.ID, StartedAt: job.StartedAt, RequestsSent: &st.Sent, RequestsBlocked: &st.BlockedTotal}
			if p := progress.Load(); p != nil {
				params.Phase, params.Urls = &p.Phase, new(int32(p.URLs)) //nolint:gosec // bounded by the adapter
			}
			if params.Session, err = stored(session.Load()); err != nil {
				log.DebugContext(ctx, "save the session of a scan", "error", err)
			}
			if err := q.SetScanJobProgress(ctx, params); err != nil {
				log.DebugContext(ctx, "save the progress of a scan", "error", err)
			}
			return true
		})
	})
	res, err := s.sandbox.Run(runCtx, spec)
	res.Spec = spec
	if spec.DiscardStderr {
		res.Stderr = nil
	}
	cancel()
	wg.Wait()
	return targetRun{res: res, err: err, voided: voided.Load(), lost: lost.Load(), state: state.Load(), codes: codes}
}

// every calls do now and every watchEvery, each time with a limit, until the
// context ends or do returns false.
func (s *Scheduler) every(ctx context.Context, do func(ctx context.Context) bool) {
	ticker := time.NewTicker(s.watchEvery)
	defer ticker.Stop()
	for {
		dctx, cancel := context.WithTimeout(ctx, gatewayTimeout)
		more := do(dctx)
		cancel()
		if !more {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// closeAccess ends the job's access, also while the worker shuts down, and
// returns what happened in it. Closing it twice returns the same.
func (s *Scheduler) closeAccess(ctx context.Context, log *slog.Logger, job ToolJob) (gateway.State, bool) {
	ctx = context.WithoutCancel(ctx)
	var err error
	for try := range closeTries {
		if try > 0 {
			time.Sleep(s.watchEvery / 5)
		}
		cctx, cancel := context.WithTimeout(ctx, gatewayTimeout)
		var st gateway.State
		st, err = s.access.Close(cctx, job.Target.Access)
		cancel()
		if err == nil {
			return st, true
		}
		if errors.Is(err, gateway.ErrScanNotOpen) {
			return gateway.State{}, false
		}
	}
	log.ErrorContext(ctx, "close the access of a scan; it ends by itself in a minute", "error", err)
	return gateway.State{}, false
}

// notAllowed says whether a host of the scope has an address that is not
// approved, or that nobody can approve.
func notAllowed(st gateway.State) bool {
	return slices.ContainsFunc(st.Problems, func(p gateway.Problem) bool {
		return p.Reason == gateway.ReasonAddress || p.Reason == gateway.ReasonAddressNotApproved
	})
}

// startProblem is why the host of the start URL did not answer, or empty. The
// gateway says it, and not the tool, whose output is not trusted.
func startProblem(startURL string, st gateway.State) gateway.Reason {
	l, _ := scope.Locate(startURL)
	for _, p := range st.Problems {
		if p.Host == l.Host {
			return p.Reason
		}
	}
	return ""
}

// askForAddresses asks the admins for the new addresses of the target (F-002).
func (s *Scheduler) askForAddresses(ctx context.Context, log *slog.Logger, job ToolJob, st gateway.State) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	for _, p := range st.Problems {
		log.WarnContext(ctx, "scan stopped: a host of the target has an address that is not allowed", "host", p.Name, "port", p.Port, "reason", string(p.Reason))
		if p.Reason != gateway.ReasonAddressNotApproved || len(p.Addresses) == 0 {
			continue
		}
		n, err := targets.AskForFound(octx, s.pool, targets.Found{
			ProjectID: job.ProjectID, TargetID: job.Target.ID, ScanID: job.ScanID, LaunchedBy: job.Target.LaunchedBy,
			Host: p.Host, Addresses: p.Addresses,
		}, s.now())
		if err != nil {
			log.ErrorContext(ctx, "ask for the approval of an address that a scan found", "error", err)
			continue
		}
		log.InfoContext(ctx, "asked the admins for addresses that a scan found", "count", n)
	}
}

// keepFigures stores what the access of a cancelled scan did.
func (s *Scheduler) keepFigures(ctx context.Context, log *slog.Logger, job ToolJob, st gateway.State) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	err := pgx.BeginFunc(octx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		status, err := q.LockScanByID(octx, job.ScanID)
		if err != nil || status != string(StatusCancelled) {
			return err
		}
		return storeAccess(octx, q, job, st)
	})
	if err != nil {
		log.ErrorContext(ctx, "record the requests of a cancelled scan", "error", err)
	}
}

// release says that a job does nothing more, if it was cancelled. Until then
// its test user is in use, and the next scan of the target waits.
func (s *Scheduler) release(ctx context.Context, log *slog.Logger, job ToolJob) {
	octx, cancel := outcomeCtx(ctx)
	defer cancel()
	if err := sqlc.New(s.pool).ReleaseScanJob(octx, job.ID); err != nil {
		log.ErrorContext(ctx, "say that a cancelled scan has stopped", "error", err)
	}
}

// storeAccess stores what the access of a job did, once the job has ended.
func storeAccess(ctx context.Context, q *sqlc.Queries, job ToolJob, st gateway.State) error {
	figures := sqlc.SetScanJobFiguresParams{ID: job.ID, RequestsSent: st.Sent, RequestsBlocked: st.BlockedTotal}
	if st.StartError != 0 {
		figures.StartError = new(int32(st.StartError)) //nolint:gosec // a status code
	}
	n, err := q.SetScanJobFigures(ctx, figures)
	if err != nil || n == 0 || len(st.Blocked) == 0 {
		return err
	}
	rows := make([]sqlc.InsertBlockedRequestsParams, len(st.Blocked))
	for i, b := range st.Blocked {
		rows[i] = sqlc.InsertBlockedRequestsParams{
			ScanID: job.ScanID, Position: int32(i), //nolint:gosec // at most 1,000
			Method: storable(b.Method, 32), Url: storable(b.URL, MaxURL), Reason: string(b.Reason), Count: b.Count,
		}
	}
	_, err = q.InsertBlockedRequests(ctx, rows)
	return err
}

// storable makes a text that a scanned application or a tool chose fit in the
// database.
func storable(s string, maxBytes int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

// grouped is what the vulnerabilities need to know about the scan of a target.
func (job ToolJob) grouped(r result) *vulns.Target {
	if job.Target == nil {
		return nil
	}
	out := &vulns.Target{
		ID: job.Target.ID, TestUser: job.Target.TestUser, Rules: r.out.Dynamic.Rules, Answered: r.access.Pages, Partial: r.reason != "",
	}
	if job.Target.TestUser != nil && (r.session == nil || r.session.LostSeconds > 0) {
		// The pages that it did not see as the test user may have answered well.
		out.Partial = true
	}
	return out
}
