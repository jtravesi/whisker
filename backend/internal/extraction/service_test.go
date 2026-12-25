package extraction

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/dbtest"
	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
)

var limits = archive.Limits{MaxBytes: 2 << 30, MaxEntries: 100_000, MaxPathBytes: 1024, MaxDepth: 64}

type fakeSandbox struct {
	mu       sync.Mutex
	result   func(spec jobs.Spec) (jobs.Result, error)
	volErr   error
	volumes  map[string]bool
	inUse    map[string]bool
	runs     []jobs.Spec
	cleanups int
	// leftovers are job containers per upload id, as RemoveJobs sees them.
	leftovers map[string]int
}

func newSandbox() *fakeSandbox {
	return &fakeSandbox{volumes: map[string]bool{}, inUse: map[string]bool{}, leftovers: map[string]int{}}
}

func (s *fakeSandbox) Run(_ context.Context, spec jobs.Spec) (jobs.Result, error) {
	s.mu.Lock()
	s.runs = append(s.runs, spec)
	fn := s.result
	s.mu.Unlock()
	return fn(spec)
}

func (s *fakeSandbox) RemoveJobs(_ context.Context, key, value string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != docker.LabelUpload {
		return 0, errors.New("unexpected label")
	}
	n := s.leftovers[value]
	delete(s.leftovers, value)
	if n > 0 {
		// The leftover held the volume.
		delete(s.inUse, docker.CodeVolumeName(uuid.MustParse(value)))
	}
	return n, nil
}

func (s *fakeSandbox) FreshVolume(_ context.Context, name string, labels map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.volErr != nil {
		return s.volErr
	}
	if s.inUse[name] {
		return fmt.Errorf("volume in use: %w", jobs.ErrDocker)
	}
	if labels[docker.LabelUpload] == "" {
		return errors.New("missing upload label")
	}
	s.volumes[name] = true
	return nil
}

func (s *fakeSandbox) RemoveVolume(_ context.Context, name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse[name] {
		return true, nil
	}
	delete(s.volumes, name)
	return false, nil
}

func (s *fakeSandbox) Volumes(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for v := range s.volumes {
		out = append(out, v)
	}
	return out, nil
}

func (s *fakeSandbox) Cleanup(context.Context, string, time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanups++
	return 0, nil
}

func (s *fakeSandbox) hasVolume(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.volumes[name]
}

func output(t *testing.T, out Output) []byte {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

type fixture struct {
	t       *testing.T
	ctx     context.Context
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	svc     *Service
	box     *fakeSandbox
	clock   time.Time
	user    uuid.UUID
	project uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.NewMigrated(t)
	f := &fixture{
		t: t, ctx: context.Background(), pool: pool, q: sqlc.New(pool), box: newSandbox(),
		clock: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
	}
	f.svc = NewService(pool, f.box, Config{
		Image: "whisker-backend:local", UploadsVolume: "whisker_uploads", Timeout: 10 * time.Minute,
		MemoryBytes: 512 << 20, NanoCPUs: 1e9, Concurrency: 2, Limits: limits,
	}, slog.New(slog.DiscardHandler))
	f.svc.now = func() time.Time { return f.clock }
	u, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Username: "analyst", GlobalRole: "user", PasswordHash: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	f.user = u.ID
	p, err := f.q.CreateProject(f.ctx, sqlc.CreateProjectParams{
		Name: "webshop", ReportLanguage: "en", CvssVersion: "4.0", CreatedBy: u.ID, Now: f.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.project = p.ID
	return f
}

// upload inserts an upload created ago before the clock.
func (f *fixture) upload(ago time.Duration) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	_, err := f.q.CreateCodeUpload(f.ctx, sqlc.CreateCodeUploadParams{
		ID: id, ProjectID: f.project, FileName: "app.zip", SizeBytes: 10,
		Sha256: strings.Repeat("a", 64), Format: "zip", UploadedBy: f.user, Now: f.clock.Add(-ago),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) row(id uuid.UUID) sqlc.CodeUpload {
	f.t.Helper()
	r, err := f.q.GetCodeUpload(f.ctx, sqlc.GetCodeUploadParams{ProjectID: f.project, ID: id})
	if err != nil {
		f.t.Fatal(err)
	}
	return r.CodeUpload
}

func (f *fixture) claim() Claim {
	f.t.Helper()
	c, ok, err := f.svc.Claim(f.ctx)
	if err != nil || !ok {
		f.t.Fatalf("claim: %v %v", ok, err)
	}
	return c
}

func (f *fixture) noClaim() {
	f.t.Helper()
	if c, ok, err := f.svc.Claim(f.ctx); err != nil || ok {
		f.t.Fatalf("unexpected claim: %+v %v", c, err)
	}
}

func (f *fixture) rejections() []sqlc.AuditLog {
	f.t.Helper()
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []sqlc.AuditLog
	for _, e := range all {
		if e.Action == string(audit.ActionUploadRejected) {
			out = append(out, e)
		}
	}
	return out
}

func (f *fixture) returns(res jobs.Result, err error) {
	f.box.result = func(jobs.Spec) (jobs.Result, error) { return res, err }
}

func TestClaimOrderAndLocks(t *testing.T) {
	f := newFixture(t)
	older := f.upload(2 * time.Minute)
	newer := f.upload(time.Minute)

	// A claim held in an open transaction locks its row: another claimer
	// skips it and takes the next one.
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	first, err := sqlc.New(tx).ClaimExtraction(f.ctx, sqlc.ClaimExtractionParams{Now: f.clock, LeaseExpiredBefore: f.clock.Add(-time.Hour)})
	if err != nil || first.ID != older {
		t.Fatalf("first claim: %v %v", first.ID, err)
	}
	second := f.claim()
	if second.ID != newer || second.Attempts != 0 || !second.StartedAt.Equal(f.clock) {
		t.Fatalf("second claim: %+v", second)
	}
	f.noClaim()
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if r := f.row(older); r.Status != "extracting" || r.ExtractStartedAt == nil {
		t.Fatalf("claimed row: %+v", r)
	}
	f.noClaim()
}

func TestClaimSkipsAndLease(t *testing.T) {
	f := newFixture(t)
	f.upload(time.Minute)
	if _, err := f.q.DeleteProjectCode(f.ctx, sqlc.DeleteProjectCodeParams{ProjectID: f.project, Now: f.clock}); err != nil {
		t.Fatal(err)
	}
	f.noClaim()

	id := f.upload(time.Minute)
	c := f.claim()
	if c.ID != id {
		t.Fatalf("claimed %v", c.ID)
	}
	// Still within the lease: not claimed again.
	f.clock = f.clock.Add(10 * time.Minute)
	f.noClaim()
	// The worker stopped mid-job: the lease expires and the upload is
	// claimed again, with a new token.
	f.clock = f.clock.Add(6 * time.Minute)
	again := f.claim()
	if again.ID != id || again.StartedAt.Equal(c.StartedAt) {
		t.Fatalf("reclaim: %+v", again)
	}
	// A job the first worker left behind is removed before the volume is
	// prepared again.
	f.box.leftovers[id.String()] = 1
	f.box.inUse[docker.CodeVolumeName(id)] = true
	// The first worker's late outcome is ignored.
	f.returns(jobs.Result{Output: docker.Output{Stdout: output(t, Output{Status: StatusReady, Result: &archive.Result{Files: 1}})}}, nil)
	f.svc.Process(f.ctx, c)
	if r := f.row(id); r.Status != "extracting" || !r.ExtractStartedAt.Equal(again.StartedAt) {
		t.Fatalf("stale outcome recorded: %+v", r)
	}
	f.svc.Process(f.ctx, again)
	if r := f.row(id); r.Status != "ready" {
		t.Fatalf("current outcome not recorded: %+v", r)
	}
	if f.box.leftovers[id.String()] != 0 {
		t.Fatal("leftover job not removed")
	}
}

func TestProcessReady(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	res := &archive.Result{Files: 238, Dirs: 47, Bytes: 2_102_808, Skipped: archive.Skipped{Symlinks: 2, Hardlinks: 1, Special: 3}, Root: "shop-1.2"}
	f.returns(jobs.Result{Output: docker.Output{
		Stdout: output(t, Output{Status: StatusReady, Result: res}),
		Stderr: []byte(`{"msg":"archive extracted"}`),
	}}, nil)
	f.svc.Process(f.ctx, f.claim())

	r := f.row(id)
	if r.Status != "ready" || r.RejectReason != nil || r.FilesDeletedAt != nil || r.ExtractStartedAt != nil ||
		r.ExtractedAt == nil || !r.ExtractedAt.Equal(f.clock) ||
		*r.ExtractedFiles != 238 || *r.ExtractedBytes != 2_102_808 ||
		*r.SkippedSymlinks != 2 || *r.SkippedHardlinks != 1 || *r.SkippedSpecial != 3 || r.RootDir == nil || *r.RootDir != "shop-1.2" {
		t.Fatalf("row: %+v", r)
	}
	vol := docker.CodeVolumeName(id)
	if !f.box.hasVolume(vol) {
		t.Fatal("code volume not created")
	}

	// The job: the archive read-only through a subpath, the code volume
	// writable, the limits in its environment.
	s := f.box.runs[0]
	want := []jobs.Mount{
		{Volume: "whisker_uploads", Subpath: id.String(), Target: archivePath, ReadOnly: true},
		{Volume: vol, Target: codePath},
	}
	if !slices.Equal(s.Mounts, want) || s.Kind != "extract" || s.Image != "whisker-backend:local" ||
		!slices.Equal(s.Cmd, []string{"extract", "--archive", archivePath, "--dest", codePath}) ||
		s.Limits.Timeout != 10*time.Minute || s.Limits.MemoryBytes != 512<<20 || s.Limits.NanoCPUs != 1e9 ||
		s.Labels[docker.LabelUpload] != id.String() {
		t.Fatalf("spec: %+v", s)
	}
	for _, e := range []string{"UPLOAD_MAX_EXTRACTED_MB=2048", "UPLOAD_MAX_FILES=100000", "UPLOAD_MAX_PATH_BYTES=1024", "UPLOAD_MAX_PATH_DEPTH=64"} {
		if !slices.Contains(s.Env, e) {
			t.Errorf("env lacks %s: %v", e, s.Env)
		}
	}
	if len(f.rejections()) != 0 {
		t.Fatal("ready upload audited as rejected")
	}
}

func TestProcessRejected(t *testing.T) {
	cases := map[string]struct {
		res  jobs.Result
		want archive.Reason
	}{
		"unsafe paths": {jobs.Result{Output: docker.Output{Stdout: []byte(`{"status":"rejected","reason":"unsafe_paths"}` + "\n")}}, archive.ReasonUnsafePaths},
		"too many":     {jobs.Result{Output: docker.Output{Stdout: []byte(`{"status":"rejected","reason":"too_many_files"}` + "\n")}}, archive.ReasonTooManyFiles},
		"timed out":    {jobs.Result{TimedOut: true, ExitCode: 137}, archive.ReasonTooLarge},
		"oom killed":   {jobs.Result{OOMKilled: true, ExitCode: 137}, archive.ReasonTooLarge},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			id := f.upload(time.Minute)
			f.returns(c.res, nil)
			f.svc.Process(f.ctx, f.claim())

			r := f.row(id)
			if r.Status != "rejected" || r.RejectReason == nil || *r.RejectReason != string(c.want) ||
				r.FilesDeletedAt == nil || r.ExtractedAt != nil || r.ExtractStartedAt != nil {
				t.Fatalf("row: %+v", r)
			}
			if f.box.hasVolume(docker.CodeVolumeName(id)) {
				t.Fatal("rejected upload's volume kept")
			}
			events := f.rejections()
			if len(events) != 1 {
				t.Fatalf("audit: %d events", len(events))
			}
			e := events[0]
			var d map[string]any
			_ = json.Unmarshal(e.Details, &d)
			if e.ActorUserID != nil || e.Outcome != "failure" || e.Reason == nil || *e.Reason != string(c.want) ||
				e.ProjectID == nil || *e.ProjectID != f.project ||
				d["via"] != "extraction" || d["upload_id"] != id.String() || d["file_name"] != "app.zip" || d["project_name"] != "webshop" {
				t.Fatalf("audit event: %+v %v", e, d)
			}
		})
	}
}

func TestRejectionFailsWaitingScan(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	if _, err := f.q.MarkUploadScanned(f.ctx, sqlc.MarkUploadScannedParams{ProjectID: f.project, ID: id, Now: f.clock}); err != nil {
		t.Fatal(err)
	}
	scan, err := f.q.CreateScan(f.ctx, sqlc.CreateScanParams{
		ID: uuid.New(), ProjectID: f.project, Number: 1, Mode: "sast", UploadID: &id,
		Tools: []string{"opengrep", "trivy-sca"}, LaunchedBy: f.user, Now: f.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range scan.Tools {
		if err := f.q.CreateScanJob(f.ctx, sqlc.CreateScanJobParams{ScanID: scan.ID, Tool: tool, Now: f.clock}); err != nil {
			t.Fatal(err)
		}
	}
	f.returns(jobs.Result{Output: docker.Output{Stdout: []byte(`{"status":"rejected","reason":"unsafe_paths"}` + "\n")}}, nil)
	f.svc.Process(f.ctx, f.claim())

	got, err := f.q.GetScan(f.ctx, sqlc.GetScanParams{ProjectID: f.project, ID: scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	s := got.Scan
	if s.Status != "failed" || s.FailReason == nil || *s.FailReason != "upload_rejected" || s.FinishedAt == nil {
		t.Fatalf("scan: %+v", s)
	}
	js, err := f.q.ListScanJobs(f.ctx, []uuid.UUID{scan.ID})
	if err != nil || len(js) != 2 {
		t.Fatalf("jobs: %v %v", js, err)
	}
	for _, j := range js {
		if j.Status != "cancelled" || j.FinishedAt == nil {
			t.Fatalf("job: %+v", j)
		}
	}
}

func TestProcessSandboxFailures(t *testing.T) {
	failures := map[string]jobs.Result{
		"exit code":        {ExitCode: 1, Output: docker.Output{Stderr: []byte("disk full")}},
		"garbage":          {Output: docker.Output{Stdout: []byte("not json")}},
		"truncated":        {Output: docker.Output{Stdout: []byte(`{"status":"ready"`), StdoutTruncated: true}},
		"unknown reason":   {Output: docker.Output{Stdout: []byte(`{"status":"rejected","reason":"evil"}` + "\n")}},
		"two lines":        {Output: docker.Output{Stdout: []byte("noise\n" + `{"status":"rejected","reason":"too_large"}` + "\n")}},
		"counts too large": {Output: docker.Output{Stdout: []byte(`{"status":"ready","result":{"files":100001,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`)}},
	}
	for name, res := range failures {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			id := f.upload(time.Minute)
			f.returns(res, nil)
			for attempt := 1; attempt < MaxAttempts; attempt++ {
				f.svc.Process(f.ctx, f.claim())
				r := f.row(id)
				if r.Status != "uploaded" || r.ExtractAttempts != int32(attempt) || r.ExtractAfter == nil || //nolint:gosec // small
					!r.ExtractAfter.Equal(f.clock.Add(time.Minute)) || r.FilesDeletedAt != nil {
					t.Fatalf("attempt %d: %+v", attempt, r)
				}
				f.noClaim() // backing off
				f.clock = f.clock.Add(time.Minute)
			}
			// The last attempt rejects it as unsupported.
			f.svc.Process(f.ctx, f.claim())
			r := f.row(id)
			if r.Status != "rejected" || *r.RejectReason != string(archive.ReasonUnsupported) || r.FilesDeletedAt == nil {
				t.Fatalf("after %d attempts: %+v", MaxAttempts, r)
			}
			if len(f.rejections()) != 1 {
				t.Fatal("rejection not audited")
			}
		})
	}
}

func TestProcessDockerDown(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	f.returns(jobs.Result{}, fmt.Errorf("create: %w", jobs.ErrDocker))
	for range MaxAttempts + 1 {
		f.svc.Process(f.ctx, f.claim())
		r := f.row(id)
		if r.Status != "uploaded" || r.ExtractAttempts != 0 || !r.ExtractAfter.Equal(f.clock.Add(time.Minute)) {
			t.Fatalf("row: %+v", r)
		}
		f.clock = f.clock.Add(time.Minute)
	}

	// The volume cannot be prepared: the same.
	f.box.volErr = fmt.Errorf("volume: %w", jobs.ErrDocker)
	f.svc.Process(f.ctx, f.claim())
	if r := f.row(id); r.Status != "uploaded" || r.ExtractAttempts != 0 {
		t.Fatalf("row: %+v", r)
	}
	f.box.volErr = nil

	// Docker is back.
	f.clock = f.clock.Add(time.Minute)
	f.returns(jobs.Result{Output: docker.Output{Stdout: output(t, Output{Status: StatusReady, Result: &archive.Result{Files: 1}})}}, nil)
	f.svc.Process(f.ctx, f.claim())
	if r := f.row(id); r.Status != "ready" {
		t.Fatalf("row: %+v", r)
	}
	if len(f.rejections()) != 0 {
		t.Fatal("docker outage rejected the upload")
	}
}

func TestProcessRefused(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	f.returns(jobs.Result{}, fmt.Errorf("create: %w", jobs.ErrRefused))
	for range MaxAttempts + 1 {
		f.svc.Process(f.ctx, f.claim())
		r := f.row(id)
		if r.Status != "uploaded" || r.ExtractAttempts != 0 || !r.ExtractAfter.Equal(f.clock.Add(time.Minute)) {
			t.Fatalf("row: %+v", r)
		}
		f.clock = f.clock.Add(time.Minute)
	}
	if len(f.rejections()) != 0 {
		t.Fatal("a refused job rejected the upload")
	}
}

// A worker whose claim was taken over must not undo the new outcome: no
// rejection, no audit entry, and the new claim's volume stays.
func TestStaleRejectionKeepsVolume(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	stale := f.claim()
	f.clock = f.clock.Add(f.svc.cfg.Timeout + leaseMargin + time.Second)
	current := f.claim()
	f.returns(jobs.Result{Output: docker.Output{Stdout: output(t, Output{Status: StatusReady, Result: &archive.Result{Files: 1}})}}, nil)
	f.svc.Process(f.ctx, current)
	if r := f.row(id); r.Status != "ready" || !f.box.hasVolume(docker.CodeVolumeName(id)) {
		t.Fatalf("current claim: %+v", r)
	}

	f.box.result = nil // the stale job ended before this point
	f.svc.reject(f.ctx, f.svc.logger, stale, archive.ReasonTooLarge)
	if r := f.row(id); r.Status != "ready" || r.FilesDeletedAt != nil {
		t.Fatalf("stale rejection recorded: %+v", r)
	}
	if !f.box.hasVolume(docker.CodeVolumeName(id)) {
		t.Fatal("stale rejection removed the volume")
	}
	if len(f.rejections()) != 0 {
		t.Fatal("stale rejection audited")
	}
}

func TestProcessShutdown(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	ctx, cancel := context.WithCancel(f.ctx)
	c := f.claim()
	f.box.result = func(jobs.Spec) (jobs.Result, error) {
		cancel()
		return jobs.Result{}, context.Canceled
	}
	f.svc.Process(ctx, c)
	r := f.row(id)
	if r.Status != "uploaded" || r.ExtractAttempts != 0 || !r.ExtractAfter.Equal(f.clock) {
		t.Fatalf("row: %+v", r)
	}
	f.claim() // claimable again at once
}

func TestDeleteDuringExtraction(t *testing.T) {
	f := newFixture(t)
	id := f.upload(time.Minute)
	c := f.claim()
	if _, err := f.q.DeleteProjectCode(f.ctx, sqlc.DeleteProjectCodeParams{ProjectID: f.project, Now: f.clock}); err != nil {
		t.Fatal(err)
	}
	f.returns(jobs.Result{Output: docker.Output{Stdout: output(t, Output{Status: StatusReady, Result: &archive.Result{Files: 1}})}}, nil)
	f.svc.Process(f.ctx, c)
	r := f.row(id)
	if r.Status != "ready" || r.FilesDeletedAt == nil {
		t.Fatalf("row: %+v", r)
	}
	// The sweep then removes its volume.
	if _, err := f.svc.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.box.hasVolume(docker.CodeVolumeName(id)) {
		t.Fatal("deleted code's volume kept")
	}
}

func TestSweep(t *testing.T) {
	f := newFixture(t)
	live := f.upload(time.Minute)
	deleted := f.upload(time.Minute)
	busy := f.upload(time.Minute)
	if _, err := f.pool.Exec(f.ctx, `UPDATE code_uploads SET files_deleted_at = $1 WHERE id = ANY($2)`, f.clock, []uuid.UUID{deleted, busy}); err != nil {
		t.Fatal(err)
	}
	gone := uuid.New() // its project was deleted
	for _, id := range []uuid.UUID{live, deleted, busy, gone} {
		f.box.volumes[docker.CodeVolumeName(id)] = true
	}
	f.box.volumes["whisker-other"] = true
	f.box.inUse[docker.CodeVolumeName(busy)] = true

	n, err := f.svc.Sweep(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("removed %d", n)
	}
	for id, keep := range map[uuid.UUID]bool{live: true, deleted: false, busy: true, gone: false} {
		if f.box.hasVolume(docker.CodeVolumeName(id)) != keep {
			t.Errorf("volume of %v: kept=%v, want %v", id, !keep, keep)
		}
	}
	if !f.box.hasVolume("whisker-other") {
		t.Error("unrelated volume removed")
	}
	if f.box.cleanups != 1 {
		t.Error("job containers not cleaned up")
	}
}

func TestRunLoop(t *testing.T) {
	f := newFixture(t)
	f.svc.poll = 10 * time.Millisecond
	ids := []uuid.UUID{f.upload(3 * time.Minute), f.upload(2 * time.Minute), f.upload(time.Minute)}
	f.returns(jobs.Result{Output: docker.Output{Stdout: output(t, Output{Status: StatusReady, Result: &archive.Result{Files: 1}})}}, nil)

	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() { f.svc.Run(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		ready := 0
		for _, id := range ids {
			if f.row(id).Status == "ready" {
				ready++
			}
		}
		if ready == len(ids) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d ready", ready, len(ids))
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestParseOutput(t *testing.T) {
	good := map[string]string{
		"ready":    `{"status":"ready","result":{"files":2,"dirs":1,"bytes":10,"skipped":{"symlinks":1,"hardlinks":0,"special":0}}}` + "\n",
		"rejected": `{"status":"rejected","reason":"unsafe_paths"}` + "\n",
		"root":     `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":"shop-1.2"}}` + "\n",
	}
	for name, in := range good {
		if _, err := ParseOutput([]byte(in), limits); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]string{
		"empty":           "",
		"unknown field":   `{"status":"ready","result":{"files":1,"dirs":0,"bytes":0,"skipped":{"symlinks":0,"hardlinks":0,"special":0}},"x":1}`,
		"ready no result": `{"status":"ready"}`,
		"ready reason":    `{"status":"ready","reason":"too_large","result":{"files":1,"dirs":0,"bytes":0,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`,
		"negative":        `{"status":"ready","result":{"files":-1,"dirs":0,"bytes":0,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`,
		"bytes over":      `{"status":"ready","result":{"files":1,"dirs":0,"bytes":3000000000,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`,
		"skipped over":    `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":100001}}}`,
		"huge number":     `{"status":"ready","result":{"files":99999999999999999999,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`,
		"rejected result": `{"status":"rejected","reason":"too_large","result":{"files":1,"dirs":0,"bytes":0,"skipped":{"symlinks":0,"hardlinks":0,"special":0}}}`,
		"no reason":       `{"status":"rejected"}`,
		"other status":    `{"status":"done"}`,
		"two values":      `{"status":"rejected","reason":"too_large"} {"status":"ready"}`,
		"trailing brace":  `{"status":"rejected","reason":"too_large"}}`,
		"two lines":       "noise\n" + `{"status":"rejected","reason":"too_large"}`,
		"no newline":      `{"status":"rejected","reason":"too_large"}`,
		"root path":       `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":"a/b"}}`,
		"root parent":     `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":".."}}`,
		"root control":    `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":"a\u0007"}}`,
		"root bidi":       `{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":"a\u202e"}}`,
		"root too long":   strings.Replace(`{"status":"ready","result":{"files":1,"dirs":0,"bytes":1,"skipped":{"symlinks":0,"hardlinks":0,"special":0},"root":"ROOT"}}`, "ROOT", strings.Repeat("a", 256), 1),
		"carriage return": `{"status":"rejected",` + "\r" + `"reason":"too_large"}`,
	}
	for name, in := range bad {
		if name != "no newline" {
			in += "\n"
		}
		if _, err := ParseOutput([]byte(in), limits); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
