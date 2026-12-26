package scans

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: err = %v, want %v", what, got, want)
	}
}

func TestLaunchAuthorization(t *testing.T) {
	f := newFixture(t)
	try := func(p auth.Principal, project uuid.UUID) error {
		_, err := f.svc.Launch(f.ctx, p, project, Launch{Mode: ModeSAST, UploadID: new(f.upload(f.project, "ready")), Tools: []string{"opengrep"}}, testMeta)
		return err
	}
	wantErr(t, "viewer", try(f.viewer, f.project), projects.ErrForbidden)
	wantErr(t, "outsider", try(f.outsider, f.project), projects.ErrNotFound)
	wantErr(t, "unknown project", try(f.analyst, uuid.New()), projects.ErrNotFound)
	for name, p := range map[string]auth.Principal{"analyst": f.analyst, "manager": f.manager, "admin": f.admin} {
		if err := try(p, f.project); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "archived", try(f.manager, f.project), projects.ErrArchived)
	if n := f.scans(f.admin, &f.project, Filter{}).Total; n != 3 {
		t.Errorf("scans recorded: %d, want 3", n)
	}
}

func TestLaunchUploadStates(t *testing.T) {
	f := newFixture(t)
	launch := func(upload uuid.UUID) error {
		_, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"opengrep"}}, testMeta)
		return err
	}
	// Uploads still being extracted are accepted: the scan waits.
	for _, state := range []string{"uploaded", "extracting", "ready"} {
		if err := launch(f.upload(f.project, state)); err != nil {
			t.Errorf("%s upload: %v", state, err)
		}
	}
	wantErr(t, "rejected", launch(f.upload(f.project, "rejected")), ErrUploadUnavailable)
	wantErr(t, "code deleted", launch(f.upload(f.project, "deleted")), ErrUploadUnavailable)
	wantErr(t, "unknown upload", launch(uuid.New()), ErrUploadNotFound)
	// IDOR: an upload of another project is unknown here, and stays
	// unused.
	foreign := f.upload(f.other, "ready")
	wantErr(t, "other project's upload", launch(foreign), ErrUploadNotFound)
	if st, err := f.q.GetUploadScanState(f.ctx, sqlGetUploadScanState(f.other, foreign)); err != nil || st.Scanned {
		t.Errorf("foreign upload marked: %+v %v", st, err)
	}
	// One upload, one scan.
	used := f.upload(f.project, "ready")
	if err := launch(used); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "used upload", launch(used), ErrUploadUsed)
}

func TestLaunchRecordsScan(t *testing.T) {
	f := newFixture(t)
	upload := f.upload(f.project, "uploaded")
	s := f.launch(upload, "trivy-sca", "opengrep")
	if s.Number != 1 || s.Status != StatusQueued || s.Mode != ModeSAST || s.UploadID != upload || s.UploadFileName != "app.zip" ||
		s.LaunchedBy != f.analyst.UserID || s.LaunchedByUsername != "analyst" || s.StartedAt != nil || s.FinishedAt != nil ||
		!slices.Equal(s.Tools, []string{"trivy-sca", "opengrep"}) || !s.CreatedAt.Equal(f.clock) {
		t.Fatalf("scan: %+v", s)
	}
	if len(s.Jobs) != 2 || s.Jobs[0].Tool != "trivy-sca" || s.Jobs[1].Tool != "opengrep" ||
		s.Jobs[0].Status != StatusQueued || s.Jobs[1].Status != StatusQueued {
		t.Fatalf("jobs in the order chosen: %+v", s.Jobs)
	}
	if st, _ := f.q.GetUploadScanState(f.ctx, sqlGetUploadScanState(f.project, upload)); !st.Scanned {
		t.Error("upload not marked as used")
	}
	if s2 := f.launch(f.upload(f.project, "ready"), "opengrep"); s2.Number != 2 {
		t.Errorf("second scan number %d", s2.Number)
	}
	events := f.audit(f.project)
	if len(events) != 2 {
		t.Fatalf("audit: %d events", len(events))
	}
	e := events[0]
	d := details(t, e)
	if e.Action != "scan_launched" || e.ActorUserID == nil || *e.ActorUserID != f.analyst.UserID || e.Outcome != "success" ||
		d["scan_id"] != s.ID.String() || d["number"] != float64(1) || d["mode"] != "sast" || d["upload_id"] != upload.String() ||
		d["project_name"] != "webshop" || len(d["tools"].([]any)) != 2 {
		t.Errorf("audit event: %+v %v", e, d)
	}
}

func TestLaunchRefusalsWriteNothing(t *testing.T) {
	f := newFixture(t)
	upload := f.upload(f.project, "ready")
	cases := map[string]struct {
		l    Launch
		want error
	}{
		"unavailable tool": {Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"nuclei"}}, ErrToolUnavailable},
		"other mode":       {Launch{Mode: "dast", UploadID: &upload, Tools: []string{"opengrep"}}, ErrInvalid},
		"no tools":         {Launch{Mode: ModeSAST, UploadID: &upload}, ErrInvalid},
		"duplicate tools":  {Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"opengrep", "opengrep"}}, ErrInvalid},
		"too many tools":   {Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}}, ErrInvalid},
	}
	for name, c := range cases {
		_, err := f.svc.Launch(f.ctx, f.analyst, f.project, c.l, testMeta)
		wantErr(t, name, err, c.want)
	}
	// With no tool available at all (0.1 before Opengrep lands).
	none := NewService(f.pool, Config{})
	_, err := none.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: &upload, Tools: []string{"opengrep"}}, testMeta)
	wantErr(t, "no tools offered", err, ErrToolUnavailable)

	if n := f.scans(f.admin, &f.project, Filter{}).Total; n != 0 {
		t.Errorf("%d scans recorded", n)
	}
	if st, _ := f.q.GetUploadScanState(f.ctx, sqlGetUploadScanState(f.project, upload)); st.Scanned {
		t.Error("upload marked by a refused launch")
	}
	if events := f.audit(f.project); len(events) != 0 {
		t.Errorf("audit for refused launches: %d", len(events))
	}
}

func TestConcurrentLaunches(t *testing.T) {
	f := newFixture(t)
	// Numbers stay unique and gapless.
	const n = 8
	uploads := make([]uuid.UUID, n)
	for i := range uploads {
		uploads[i] = f.upload(f.project, "ready")
	}
	var wg sync.WaitGroup
	numbers := make([]int32, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			s, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: &uploads[i], Tools: []string{"opengrep"}}, testMeta)
			numbers[i], errs[i] = s.Number, err
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(numbers)
	for i, num := range numbers {
		if num != int32(i+1) {
			t.Fatalf("numbers: %v", numbers)
		}
	}

	// Many launches on one upload: exactly one wins.
	shared := f.upload(f.project, "ready")
	var ok, used int
	var mu sync.Mutex
	for range 6 {
		wg.Go(func() {
			_, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: &shared, Tools: []string{"opengrep"}}, testMeta)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrUploadUsed):
				used++
			default:
				t.Errorf("launch: %v", err)
			}
		})
	}
	wg.Wait()
	if ok != 1 || used != 5 {
		t.Errorf("ok %d, used %d", ok, used)
	}
}

func TestListAndGet(t *testing.T) {
	f := newFixture(t)
	first := f.launch(f.upload(f.project, "ready"), "opengrep")
	second := f.launch(f.upload(f.project, "uploaded"), "opengrep", "trivy-sca")

	page, err := f.svc.List(f.ctx, f.viewer, f.project, Filter{Limit: 50})
	list, total := page.Scans, page.Total
	if err != nil || total != 2 || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("list newest first: %v %d %v", list, total, err)
	}
	if len(list[0].Jobs) != 2 || len(list[1].Jobs) != 1 {
		t.Errorf("jobs attached: %d %d", len(list[0].Jobs), len(list[1].Jobs))
	}
	if page, err := f.svc.List(f.ctx, f.viewer, f.project, Filter{Limit: 1, Offset: 1}); err != nil || page.Total != 2 || len(page.Scans) != 1 || page.Scans[0].ID != first.ID {
		t.Errorf("page: %+v %v", page, err)
	}
	if _, err := f.svc.List(f.ctx, f.outsider, f.project, Filter{Limit: 50}); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider list: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.admin, f.project, first.ID); err != nil {
		t.Errorf("admin get: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.outsider, f.project, first.ID); !errors.Is(err, projects.ErrNotFound) {
		t.Errorf("outsider get: %v", err)
	}
	// IDOR: a scan is only found through its own project.
	if _, err := f.svc.Get(f.ctx, f.outsider, f.other, first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("scan through another project: %v", err)
	}
	if _, err := f.svc.Get(f.ctx, f.viewer, f.project, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown scan: %v", err)
	}
	// A scan whose code was deleted says so.
	if got := f.get(first.ID); got.CodeDeletedAt != nil {
		t.Fatalf("code deleted too early: %v", got.CodeDeletedAt)
	}
	f.setUpload(first.UploadID, "deleted")
	if got := f.get(first.ID); got.CodeDeletedAt == nil || !got.CodeDeletedAt.Equal(f.clock) {
		t.Errorf("get: code deleted at %v", got.CodeDeletedAt)
	}
	if list := f.scans(f.viewer, &f.project, Filter{}).Scans; list[1].CodeDeletedAt == nil || list[0].CodeDeletedAt != nil {
		t.Errorf("list: code deleted at %v / %v", list[1].CodeDeletedAt, list[0].CodeDeletedAt)
	}
}

func TestCancel(t *testing.T) {
	f := newFixture(t)
	s := f.launch(f.upload(f.project, "ready"), "opengrep", "trivy-sca")
	// One job running: cancelling voids its claim.
	if _, err := f.pool.Exec(f.ctx, `UPDATE scan_jobs SET status = 'running', started_at = $1 WHERE scan_id = $2 AND tool = 'opengrep'`, f.clock, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE scans SET status = 'running', started_at = $1 WHERE id = $2`, f.clock, s.ID); err != nil {
		t.Fatal(err)
	}

	_, err := f.svc.Cancel(f.ctx, f.viewer, f.project, s.ID, testMeta)
	wantErr(t, "viewer", err, projects.ErrForbidden)
	_, err = f.svc.Cancel(f.ctx, f.outsider, f.project, s.ID, testMeta)
	wantErr(t, "outsider", err, projects.ErrNotFound)
	_, err = f.svc.Cancel(f.ctx, f.outsider, f.other, s.ID, testMeta)
	wantErr(t, "through another project", err, ErrNotFound)

	// Allowed on an archived project: it only stops work.
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusCancelled || got.CancelledBy == nil || *got.CancelledBy != f.analyst.UserID ||
		got.CancelledByUsername == nil || *got.CancelledByUsername != "analyst" || got.FinishedAt == nil || got.FailReason != nil {
		t.Fatalf("cancelled scan: %+v", got)
	}
	for _, j := range got.Jobs {
		if j.Status != StatusCancelled || j.FinishedAt == nil || j.StartedAt != nil {
			t.Errorf("job %s: %+v", j.Tool, j)
		}
	}
	_, err = f.svc.Cancel(f.ctx, f.analyst, f.project, s.ID, testMeta)
	wantErr(t, "cancel twice", err, ErrScanFinished)

	events := f.audit(f.project)
	last := events[len(events)-1]
	if d := details(t, last); last.Action != "scan_cancelled" || last.ActorUserID == nil || *last.ActorUserID != f.analyst.UserID ||
		d["scan_id"] != s.ID.String() || d["number"] != float64(1) || d["project_name"] != "webshop" {
		t.Errorf("audit: %+v %v", last, d)
	}
	if len(events) != 2 {
		t.Errorf("audit events: %d (refused cancels must not be audited)", len(events))
	}
}

func TestToolsAndDatabase(t *testing.T) {
	f := newFixture(t)
	f.svc = NewService(f.pool, Config{
		Available: testTools, OnTargets: []string{"zap"}, Correlated: []string{"opengrep", "zap"}, NeedDatabase: []string{"trivy-sca"}, TargetTimeLimit: time.Hour,
	})
	launch := func(tools ...string) error {
		_, err := f.svc.Launch(f.ctx, f.analyst, f.project, Launch{Mode: ModeSAST, UploadID: new(f.upload(f.project, "ready")), Tools: tools}, testMeta)
		return err
	}
	tools, err := f.svc.Tools(f.ctx)
	if want := []ToolInfo{
		{Name: "opengrep", Mode: ModeSAST}, {Name: "trivy-sca", Mode: ModeSAST, DatabaseMissing: true},
		{Name: "zap", Mode: ModeBlackBox, TimeLimit: time.Hour}, {Name: "zap", Mode: ModeGrayBox, TimeLimit: time.Hour},
		{Name: "opengrep", Mode: ModeWhiteBox, Required: true}, {Name: "trivy-sca", Mode: ModeWhiteBox, DatabaseMissing: true},
		{Name: "zap", Mode: ModeWhiteBox, Required: true, TimeLimit: time.Hour},
	}; err != nil || !slices.Equal(tools, want) {
		t.Fatalf("got %+v, %v", tools, err)
	}
	if err := launch("opengrep", "trivy-sca"); !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("launched without a database: %v", err)
	}
	if err := launch("opengrep"); err != nil {
		t.Fatalf("a tool that needs no database: %v", err)
	}
	for _, at := range []time.Time{f.clock.Add(-time.Hour), f.clock} {
		if err := f.q.SetVulnerabilityDB(f.ctx, at); err != nil {
			t.Fatal(err)
		}
		tools, err = f.svc.Tools(f.ctx)
		if err != nil || tools[0].DatabaseUpdatedAt != nil || tools[1].DatabaseMissing || !tools[1].DatabaseUpdatedAt.Equal(at) {
			t.Fatalf("got %+v, %v", tools, err)
		}
	}
	if err := launch("trivy-sca"); err != nil {
		t.Fatal(err)
	}
	if err := f.q.ClearVulnerabilityDB(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := launch("trivy-sca"); !errors.Is(err, ErrToolUnavailable) {
		t.Fatalf("launched without a database: %v", err)
	}
}
