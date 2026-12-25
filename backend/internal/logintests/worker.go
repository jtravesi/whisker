package logintests

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

const (
	// Kind labels the containers (docker.LabelJob).
	Kind = "login-test"

	binary = "/usr/local/bin/zapdriver"
	// memory, tmp and pids are for Firefox alone: ZAP does not start.
	memory = 1536 << 20
	tmp    = 384 << 20
	pids   = 512
	// spare is the time to start the container, out of the limit.
	spare = 10 * time.Second

	// unseenFor is how long the worker of a test may say nothing before the
	// test is over. By then the gateway has closed its access, which nobody
	// asks about: two tests must not use the same account.
	unseenFor = gateway.Lease + 15*time.Second
	// callTimeout bounds each request to the database and the scope-gateway.
	callTimeout = 5 * time.Second
	// tries to close the access of a test, and to record how it ended.
	tries = 3
	// sweepAfter is how old a container has to be to be one that was left.
	sweepAfter = 10 * time.Minute
	// maxLogged bounds what is logged of a job that went wrong.
	maxLogged = 4 << 10
	// maxSettings bounds the settings of the job, as docker-proxy does. The
	// paths go first: the gateway knows them anyway.
	maxSettings = 40 << 10
)

// Access is what the worker needs from the scope-gateway.
type Access interface {
	Open(ctx context.Context, id uuid.UUID, scan gateway.Scan) ([]byte, error)
	State(ctx context.Context, id uuid.UUID) (gateway.State, error)
	Close(ctx context.Context, id uuid.UUID) (gateway.State, error)
}

// Sandbox is what it needs from the job runner.
type Sandbox interface {
	Run(ctx context.Context, spec jobs.Spec) (jobs.Result, error)
	Cleanup(ctx context.Context, kind string, olderThan time.Duration) (int, error)
}

// Config is that of the jobs.
type Config struct {
	// Image is ZAP's, for its browser.
	Image    string
	NanoCPUs int64
	// ScansVolume has the folder of each access of the scope-gateway.
	ScansVolume string
}

// Worker runs the login tests, one at a time.
type Worker struct {
	pool    *pgxpool.Pool
	box     *secrets.Box
	sandbox Sandbox
	access  Access
	cfg     Config
	logger  *slog.Logger
	now     func() time.Time
	// poll is how often the queue is looked at, and watchEvery the test that
	// runs.
	poll, watchEvery time.Duration
}

// NewWorker returns the part of the worker. box reads the credentials.
func NewWorker(pool *pgxpool.Pool, box *secrets.Box, sandbox Sandbox, access Access, cfg Config, logger *slog.Logger) (*Worker, error) {
	if box == nil || access == nil || cfg.Image == "" || cfg.NanoCPUs <= 0 || cfg.ScansVolume == "" {
		return nil, errors.New("login tests: key, scope-gateway, image, limits and volume are required")
	}
	return &Worker{
		pool: pool, box: box, sandbox: sandbox, access: access, cfg: cfg, logger: logger, now: time.Now,
		poll: time.Second, watchEvery: time.Second,
	}, nil
}

// Run runs the tests that are asked for until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.poll)
	defer ticker.Stop()
	for {
		for ctx.Err() == nil {
			j, more, err := w.next(ctx)
			if err != nil && ctx.Err() == nil {
				w.logger.ErrorContext(ctx, "look for a login test", "error", err)
			}
			if err != nil || !more {
				break
			}
			if j != nil {
				w.process(ctx, *j)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sweep removes the containers that a worker left when it stopped.
func (w *Worker) Sweep(ctx context.Context) (int, error) {
	return w.sandbox.Cleanup(ctx, Kind, sweepAfter)
}

// job is a test with all that it needs, as it was when it started.
type job struct {
	targets.LoginTest
	project     uuid.UUID
	projectName string
	startedBy   uuid.UUID
	target      targets.Target
	user        testusers.TestUser
	creds       map[signin.Kind]signin.Secret
	approved    []gateway.Approval
	lastCode    int64
	steps       []Step
}

// next ends the tests that lost their worker, and takes the oldest of those
// that wait if none is running. more says whether there may be another.
func (w *Worker) next(ctx context.Context) (j *job, more bool, err error) {
	err = pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		q, now := sqlc.New(tx), w.now()
		lost, err := q.LostLoginTests(ctx, now.Add(-unseenFor))
		if err != nil {
			return err
		}
		for _, r := range lost {
			l := &job{
				LoginTest: targets.LoginTest{ID: r.LoginTest.ID, TargetID: r.TargetID, Target: r.TargetName, TestUserID: r.LoginTest.TestUserID, TestUser: r.TestUserName, Method: r.Method},
				project:   r.ProjectID, projectName: r.ProjectName,
			}
			if err := json.Unmarshal(r.LoginTest.Steps, &l.steps); err != nil {
				return err
			}
			// Never again by itself: it may have tried to sign in already.
			if _, err := store(ctx, q, *l, problem(l.steps, ReasonTool), nil, now); err != nil {
				return err
			}
			w.logger.WarnContext(ctx, "login test failed: its worker stopped", "login_test_id", l.ID)
		}
		r, err := q.FindLoginTest(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		more = true
		// Whoever changes something that matters to the test deletes its row,
		// so it waits for this transaction.
		j, err = w.load(ctx, q, r)
		if err != nil {
			return err
		}
		if err := ready(j.target, j.user, now); err != nil {
			// It could when somebody asked for it.
			w.logger.InfoContext(ctx, "login test cancelled: the test user cannot sign in any more", "login_test_id", j.ID, "reason", err)
			if err := record(ctx, q, *j, "cancelled", "", now); err != nil {
				return err
			}
			err := q.DeleteLoginTest(ctx, j.ID)
			j = nil
			return err
		}
		if j.creds, err = testusers.Reveal(ctx, q, w.box, j.TestUserID); err != nil {
			return err
		}
		return q.StartLoginTest(ctx, sqlc.StartLoginTestParams{ID: j.ID, Now: now})
	})
	if pg, ok := errors.AsType[*pgconn.PgError](err); ok && pg.ConstraintName == "login_tests_running_key" {
		return nil, false, nil // another worker was first
	}
	if err != nil {
		return nil, false, err
	}
	return j, more, nil
}

func (w *Worker) load(ctx context.Context, q *sqlc.Queries, r sqlc.FindLoginTestRow) (*job, error) {
	j := &job{
		LoginTest: targets.LoginTest{ID: r.LoginTest.ID, TargetID: r.TargetID, Target: r.TargetName, TestUserID: r.LoginTest.TestUserID, TestUser: r.TestUserName, Method: r.Method},
		project:   r.ProjectID, projectName: r.ProjectName, startedBy: r.LoginTest.StartedBy, lastCode: r.LastCode,
	}
	var err error
	if err = json.Unmarshal(r.LoginTest.Steps, &j.steps); err != nil {
		return nil, err
	}
	if j.target, err = targets.Load(ctx, q, j.project, j.TargetID); err != nil {
		return nil, err
	}
	if j.user, err = testusers.Load(ctx, q, w.box, j.TargetID, j.TestUserID); err != nil {
		return nil, err
	}
	rows, err := q.ListAddressesToSignIn(ctx, j.TargetID)
	if err != nil {
		return nil, err
	}
	j.approved = []gateway.Approval{}
	for _, a := range rows {
		j.approved = append(j.approved, gateway.Approval{Host: scope.Host{Name: a.Host, Port: int(a.Port)}, Address: a.Address.Unmap()})
	}
	return j, nil
}

// permission is what the scope-gateway lets the test do, with what only it
// and the job may have.
func (j job) permission() (gateway.Scan, error) {
	handover, err := engine.Handover(j.creds)
	if err != nil {
		return gateway.Scan{}, err
	}
	s := j.user.Settings
	out := gateway.Scan{
		Target: j.TargetID, Mode: gateway.LoginTest, Scope: j.target.Scope, RequestsPerSecond: j.target.MaxRequestsPerSec,
		AcceptInvalidCertificates: j.target.AcceptInvalidCerts, Approved: j.approved,
		OwnConnections: s.HTTP != nil && s.HTTP.Scheme == signin.SchemeNTLM, Handover: handover,
	}
	if s.Certificate != nil {
		out.ClientCertificate = &gateway.ClientCertificate{Hosts: s.Certificate.Hosts, PEM: gateway.Secret(j.creds[signin.KindCertificate].Reveal())}
	}
	return out, nil
}

// spec is the container. It has no credential: they come from the gateway.
func (w *Worker) spec(j job) (jobs.Spec, error) {
	cfg := engine.Config{
		Method: j.user.Method, Settings: j.user.Settings, StartURL: j.target.StartURL, Scope: j.target.Scope, LastCode: j.lastCode,
		Seconds: int64((TimeLimit - spare) / time.Second),
	}
	b, err := json.Marshal(cfg)
	if err == nil && inRequest(b) > maxSettings {
		cfg.Scope.Allowed, cfg.Scope.Excluded = nil, nil
		b, err = json.Marshal(cfg)
	}
	if err != nil {
		return jobs.Spec{}, err
	}
	return jobs.Spec{
		Kind: Kind, Image: w.cfg.Image, Entrypoint: []string{binary}, Env: []string{engine.ConfigEnv + "=" + string(b)},
		Mounts:     []jobs.Mount{{Volume: w.cfg.ScansVolume, Subpath: j.ID.String(), Target: report.ScanDir, ReadOnly: true}},
		Limits:     jobs.Limits{NanoCPUs: w.cfg.NanoCPUs, MemoryBytes: memory, Pids: pids, Timeout: TimeLimit},
		TmpfsBytes: tmp, MaxStdout: maxOutput, LogMaxBytes: opengrep.LogMaxBytes(maxOutput), WatchEvery: w.watchEvery,
	}, nil
}

// inRequest is how long the settings are once written, as a text, in the
// request that creates the container.
func inRequest(settings []byte) int {
	b, _ := json.Marshal(string(settings))
	return len(b)
}

// process runs one test: it opens its access in the scope-gateway, runs the
// job, ends the access and records how it went.
func (w *Worker) process(ctx context.Context, j job) {
	log := w.logger.With("login_test_id", j.ID, "target_id", j.TargetID)
	scan, err := j.permission()
	if err == nil {
		octx, cancel := context.WithTimeout(ctx, callTimeout)
		_, err = w.access.Open(octx, j.ID, scan)
		cancel()
	}
	if err != nil {
		log.ErrorContext(ctx, "login test failed: could not open its access", "error", err)
		w.finish(ctx, log, j, problem(j.steps, ReasonTool), nil)
		return
	}
	var hide signin.Hider
	engine.ForJob(j.creds).HideIn(&hide)
	r := w.run(ctx, log, j)
	final, closed := w.close(ctx, log, j.ID)
	used := codes(j.user.Settings.TOTP, r.out.Stdout, w.now())
	if r.err != nil && j.user.Settings.TOTP != nil {
		// Its last lines are lost: it may have just used the code of now.
		used = append(used, j.user.Settings.TOTP.Counter(w.now()))
	}
	w.saveCode(ctx, log, j, used)
	if r.voided {
		log.InfoContext(ctx, "login test stopped: it was cancelled, or what it tried changed")
		return
	}
	j.steps = withCode(r.steps, r.out.Stdout)
	for _, n := range used {
		if c, err := j.user.Settings.TOTP.Code(j.creds[signin.KindTOTPSeed], n); err == nil {
			hide.Add(c.Reveal())
		}
	}
	outcome, picture := w.judge(ctx, log, j, r, &hide, final, closed)
	w.finish(ctx, log, j, outcome, picture)
}

// ran is how the container ended.
type ran struct {
	out   jobs.Result
	err   error
	steps []Step
	// voided: the test is not there any more. lost: the gateway ended the
	// access, or stopped answering.
	voided, lost bool
}

// run runs the container while the test is there, and says how it goes.
func (w *Worker) run(ctx context.Context, log *slog.Logger, j job) ran {
	spec, err := w.spec(j)
	if err != nil {
		return ran{err: err, steps: j.steps}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	q := sqlc.New(w.pool)
	var mu sync.Mutex
	steps, saved := slices.Clone(j.steps), 0
	spec.Watch = func(out []byte) {
		mu.Lock()
		follow(steps, out)
		mu.Unlock()
		// Before the job ends: the worker may not get that far.
		if used := codes(j.user.Settings.TOTP, out, w.now()); len(used) > saved {
			w.saveCode(runCtx, log, j, used)
			saved = len(used)
		}
	}
	var voided, lost atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		w.every(runCtx, w.watchEvery, func(ctx context.Context) bool {
			mu.Lock()
			b, err := json.Marshal(steps)
			mu.Unlock()
			if err != nil {
				return true
			}
			n, err := q.KeepLoginTest(ctx, sqlc.KeepLoginTestParams{ID: j.ID, Now: w.now(), Steps: b})
			if err != nil || n > 0 {
				return true
			}
			voided.Store(true)
			cancel()
			// Now, and not when the container is gone: this stops the traffic.
			w.close(runCtx, log, j.ID)
			return false
		})
	})
	// Apart, so that a gateway that does not answer delays no cancellation.
	wg.Go(func() {
		last := time.Now()
		w.every(runCtx, 5*w.watchEvery, func(ctx context.Context) bool {
			_, err := w.access.State(ctx, j.ID)
			switch {
			case runCtx.Err() != nil:
				return false
			case errors.Is(err, gateway.ErrScanNotOpen), err != nil && time.Since(last) > gateway.Lease:
				lost.Store(true)
				cancel()
				return false
			case err == nil:
				last = time.Now()
			}
			return true
		})
	})
	out, err := w.sandbox.Run(runCtx, spec)
	cancel()
	wg.Wait()
	follow(steps, out.Stdout)
	return ran{out: out, err: err, steps: steps, voided: voided.Load(), lost: lost.Load()}
}

// every calls do now and then, each time with a limit, until the context ends
// or do returns false.
func (w *Worker) every(ctx context.Context, wait time.Duration, do func(ctx context.Context) bool) {
	ticker := time.NewTicker(wait)
	defer ticker.Stop()
	for {
		dctx, cancel := context.WithTimeout(ctx, callTimeout)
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

// saveCode stores the number of the last one-time code that was used, so that
// no other login repeats it.
func (w *Worker) saveCode(ctx context.Context, log *slog.Logger, j job, used []int64) {
	if len(used) == 0 {
		return
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
	defer cancel()
	if err := sqlc.New(w.pool).SetLastCode(dctx, sqlc.SetLastCodeParams{ID: j.TestUserID, LastCode: slices.Max(used)}); err != nil {
		log.ErrorContext(ctx, "store the number of a one-time code", "error", err)
	}
}

// close ends the access, also while the worker shuts down.
func (w *Worker) close(ctx context.Context, log *slog.Logger, id uuid.UUID) (gateway.State, bool) {
	var err error
	for try := range tries {
		if try > 0 {
			time.Sleep(w.watchEvery)
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
		var st gateway.State
		st, err = w.access.Close(cctx, id)
		cancel()
		if err == nil {
			return st, true
		}
		if errors.Is(err, gateway.ErrScanNotOpen) {
			break
		}
	}
	log.ErrorContext(ctx, "close the access of a login test; it ends by itself in a minute", "error", err)
	return gateway.State{}, false
}

// problem is an outcome that the job did not write.
func problem(steps []Step, why engine.Reason) Outcome {
	return Outcome{Result: engine.Result{Status: engine.Failed, Step: running(steps), Reason: why}}
}

// judge says how the test ended.
func (w *Worker) judge(ctx context.Context, log *slog.Logger, j job, r ran, hide *signin.Hider, final gateway.State, closed bool) (Outcome, []byte) {
	if r.err != nil || r.lost || !closed {
		if ctx.Err() == nil {
			log.ErrorContext(ctx, "login test failed: its job could not run", "error", r.err, "access_lost", r.lost || !closed)
		}
		return problem(j.steps, ReasonTool), nil
	}
	w.askForAddresses(ctx, log, j, final)
	out, picture, err := result(r.out.Stdout, j.steps, hide, final)
	switch {
	case err != nil && r.out.TimedOut:
		out = problem(j.steps, engine.ReasonTimeout)
	case err != nil:
		log.ErrorContext(ctx, "login test failed: its job gave no result", "exit_code", r.out.ExitCode, "oom_killed", r.out.OOMKilled,
			"stderr", engine.Cut(hide.Hide(string(r.out.Stderr)), maxLogged))
		out = problem(j.steps, ReasonTool)
	}
	has := func(why gateway.Reason) bool {
		return slices.ContainsFunc(final.Problems, func(p gateway.Problem) bool { return p.Reason == why })
	}
	// Whatever the page said, without that host it may be wrong.
	switch {
	case out.Status == engine.Passed:
	case has(gateway.ReasonAddressNotApproved):
		out.Status, out.Reason, out.Detail, out.Gateway, out.Host = engine.Failed, ReasonAddress, "", "", nil
	case has(gateway.ReasonAddress) && out.Gateway == "":
		out.Gateway = string(gateway.ReasonAddress) // nobody can approve it
	}
	return out, picture
}

// askForAddresses asks the admins for the new addresses of the target (F-002).
func (w *Worker) askForAddresses(ctx context.Context, log *slog.Logger, j job, final gateway.State) {
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
	defer cancel()
	for _, p := range final.Problems {
		if p.Reason != gateway.ReasonAddress && p.Reason != gateway.ReasonAddressNotApproved {
			continue
		}
		log.WarnContext(ctx, "a host of the target has an address that is not allowed", "host", p.Name, "port", p.Port, "reason", string(p.Reason))
		if p.Reason != gateway.ReasonAddressNotApproved || len(p.Addresses) == 0 {
			continue
		}
		if _, err := targets.AskForFound(octx, w.pool, targets.Found{
			ProjectID: j.project, TargetID: j.TargetID, LoginTestID: j.ID, LaunchedBy: j.startedBy, Host: p.Host, Addresses: p.Addresses,
		}, w.now()); err != nil {
			log.ErrorContext(ctx, "ask for the approval of an address that a login test found", "error", err)
		}
	}
}

// finish records how a test ended, also while the worker shuts down.
func (w *Worker) finish(ctx context.Context, log *slog.Logger, j job, out Outcome, picture []byte) {
	var err error
	for try := range tries {
		if try > 0 {
			time.Sleep(w.watchEvery)
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
		found := false
		err = pgx.BeginFunc(fctx, w.pool, func(tx pgx.Tx) (err error) {
			found, err = store(fctx, sqlc.New(tx), j, out, picture, w.now())
			return err
		})
		cancel()
		if err == nil {
			if found {
				log.InfoContext(ctx, "login test finished", "result", string(out.Status), "reason", string(out.Reason), "step", string(out.Step))
			}
			return
		}
	}
	// It ends as failed once nobody says that it goes on.
	log.ErrorContext(ctx, "how a login test ended is lost: the database did not take it", "error", err)
}

// store writes how a test ended. It returns false when it is not there any
// more.
func store(ctx context.Context, q *sqlc.Queries, j job, out Outcome, picture []byte, now time.Time) (bool, error) {
	end(j.steps, Status(out.Status), out.Step)
	steps, err := json.Marshal(j.steps)
	if err != nil {
		return false, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return false, err
	}
	n, err := q.FinishLoginTest(ctx, sqlc.FinishLoginTestParams{ID: j.ID, Status: string(out.Status), Now: now, Steps: steps, Result: b})
	if err != nil || n == 0 {
		return false, err
	}
	if len(picture) > 0 {
		if err := q.PutLoginTestPicture(ctx, sqlc.PutLoginTestPictureParams{TestUserID: j.TestUserID, Png: picture}); err != nil {
			return false, err
		}
	}
	return true, record(ctx, q, j, string(out.Status), string(out.Reason), now)
}

// record writes the end of a test in the audit log. Without an actor: no
// person did it.
func record(ctx context.Context, q *sqlc.Queries, j job, result, reason string, now time.Time) error {
	d := j.Details(result)
	d["project_name"] = j.projectName
	return audit.Record(ctx, q, now, audit.Event{Action: audit.ActionLoginTestFinished, Project: &j.project, Success: true, Reason: reason, Details: d})
}
