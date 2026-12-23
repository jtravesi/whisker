// Package scans implements the scan lifecycle of F-004 (F-011 partial):
// launching a scan on an upload, one sandboxed job per tool, cancelling,
// and the history the API lists.
//
// The api side (Service) records scans and their jobs; it never touches
// Docker (SEC-12). The worker side (Scheduler) claims jobs from the
// scan_jobs table, runs each tool through the job runner and settles the
// scan when its last job ends.
package scans

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// Status of a scan.
type Status string

// Scan statuses.
const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusDone      Status = "done"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// ModeSAST is the only scan mode in 0.1.
const ModeSAST = "sast"

// Scan fail reasons.
const (
	FailUploadRejected = "upload_rejected"
	FailToolFailed     = "tool_failed"
)

// Job fail reasons. Details go to the worker log only (SEC-53).
const (
	JobFailTimeout        = "timeout"
	JobFailOutOfMemory    = "out_of_memory"
	JobFailToolError      = "tool_error"
	JobFailOutputTooLarge = "output_too_large"
)

var (
	// ErrNotFound: no such scan in this project.
	ErrNotFound = errors.New("scan not found")
	// ErrUploadNotFound: no such upload in this project.
	ErrUploadNotFound = errors.New("upload not found")
	// ErrUploadUnavailable: the upload was rejected or its code deleted.
	ErrUploadUnavailable = errors.New("upload is rejected or its code was deleted")
	// ErrUploadUsed: another scan uses the upload (one upload, one scan).
	ErrUploadUsed = errors.New("upload is used by another scan")
	// ErrToolUnavailable: the server does not offer the tool (yet).
	ErrToolUnavailable = errors.New("tool is not available")
	// ErrInvalid: bad mode or tool list.
	ErrInvalid = errors.New("invalid scan request")
	// ErrScanFinished: the scan already ended; it cannot be cancelled.
	ErrScanFinished = errors.New("scan already finished")
)

// MaxTools bounds the tools of one scan.
const MaxTools = 8

// Scan is one scan and its jobs.
type Scan struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	// ProjectName is set in lists only.
	ProjectName    string
	Number         int32
	Mode           string
	Status         Status
	FailReason     *string
	UploadID       uuid.UUID
	UploadFileName string
	// CodeDeletedAt is set once the upload's code was deleted (F-003: "a
	// scan whose code was deleted says so").
	CodeDeletedAt       *time.Time
	Tools               []string
	LaunchedBy          uuid.UUID
	LaunchedByUsername  string
	CancelledBy         *uuid.UUID
	CancelledByUsername *string
	CreatedAt           time.Time
	StartedAt           *time.Time
	FinishedAt          *time.Time
	Jobs                []Job
}

// Job is one tool's job in a scan.
type Job struct {
	Tool       string
	Status     Status
	FailReason *string
	Findings   *int32
	// Files is set once the job is done.
	Files *Files
	// Manifests and DatabaseUpdatedAt are set by done dependency scans.
	Manifests         *int32
	DatabaseUpdatedAt *time.Time
	StartedAt         *time.Time
	FinishedAt        *time.Time
}

// Launch is a request to launch a scan.
type Launch struct {
	Mode     string
	UploadID uuid.UUID
	Tools    []string
}

// Config holds the api side's settings.
type Config struct {
	// Available lists the tools the worker runs. A scan asking for any
	// other is refused.
	Available []string
	// NeedDatabase lists the tools that need the vulnerability database:
	// refused until there is one (F-005).
	NeedDatabase []string
}

// ToolInfo is a tool the server knows, and whether a scan can use it now.
type ToolInfo struct {
	Name string
	// DatabaseMissing: it waits for the first vulnerability database.
	DatabaseMissing bool
	// DatabaseUpdatedAt is the database's publication date, for tools
	// that use it.
	DatabaseUpdatedAt *time.Time
}

// Service implements the api side of scans.
type Service struct {
	pool *pgxpool.Pool
	cfg  Config
	now  func() time.Time
}

// NewService returns the scans service.
func NewService(pool *pgxpool.Pool, cfg Config) *Service {
	return &Service{pool: pool, cfg: cfg, now: time.Now}
}

func (s *Service) inTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(sqlc.New(tx))
	})
}

func (s *Service) validate(l Launch) error {
	if l.Mode != ModeSAST || len(l.Tools) == 0 || len(l.Tools) > MaxTools {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(l.Tools))
	for _, t := range l.Tools {
		if seen[t] {
			return ErrInvalid
		}
		seen[t] = true
	}
	for _, t := range l.Tools {
		if !slices.Contains(s.cfg.Available, t) {
			return ErrToolUnavailable
		}
	}
	return nil
}

// Tools lists the tools in the order they are offered.
func (s *Service) Tools(ctx context.Context) ([]ToolInfo, error) {
	return s.tools(ctx, sqlc.New(s.pool))
}

func (s *Service) tools(ctx context.Context, q *sqlc.Queries) ([]ToolInfo, error) {
	var updated *time.Time
	switch t, err := q.GetVulnerabilityDB(ctx); {
	case err == nil:
		updated = &t
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	out := make([]ToolInfo, len(s.cfg.Available))
	for i, name := range s.cfg.Available {
		out[i].Name = name
		if slices.Contains(s.cfg.NeedDatabase, name) {
			out[i].DatabaseMissing, out[i].DatabaseUpdatedAt = updated == nil, updated
		}
	}
	return out, nil
}

// checkReady refuses tools that wait for the vulnerability database.
func (s *Service) checkReady(ctx context.Context, q *sqlc.Queries, wanted []string) error {
	infos, err := s.tools(ctx, q)
	if err != nil {
		return err
	}
	for _, t := range infos {
		if t.DatabaseMissing && slices.Contains(wanted, t.Name) {
			return ErrToolUnavailable
		}
	}
	return nil
}

// Launch records a scan on one of the project's uploads, with one queued
// job per tool, and audits it. p must be an Analyst, Manager or admin and
// the project active, both checked under the project lock. The upload is
// marked as used in the same transaction: one upload, one scan (F-003).
// An upload still being extracted is accepted; its jobs wait for it.
func (s *Service) Launch(ctx context.Context, p auth.Principal, projectID uuid.UUID, l Launch, meta auth.RequestMeta) (Scan, error) {
	var id uuid.UUID
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		if a.Archived {
			return projects.ErrArchived
		}
		if err := s.validate(l); err != nil {
			return err
		}
		if err := s.checkReady(ctx, q, l.Tools); err != nil {
			return err
		}
		now := s.now()
		if _, err := q.MarkUploadScanned(ctx, sqlc.MarkUploadScannedParams{ProjectID: projectID, ID: l.UploadID, Now: now}); err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			return uploadUnusable(ctx, q, projectID, l.UploadID)
		}
		number, err := q.NextScanNumber(ctx, projectID)
		if err != nil {
			return err
		}
		scan, err := q.CreateScan(ctx, sqlc.CreateScanParams{
			ID: uuid.New(), ProjectID: projectID, Number: number, Mode: l.Mode, UploadID: l.UploadID,
			Tools: l.Tools, LaunchedBy: p.UserID, Now: now,
		})
		if err != nil {
			return err
		}
		for _, t := range l.Tools {
			if err := q.CreateScanJob(ctx, sqlc.CreateScanJobParams{ScanID: scan.ID, Tool: t, Now: now}); err != nil {
				return err
			}
		}
		id = scan.ID
		ev := projects.AuditEvent(p, a, audit.ActionScanLaunched, meta, map[string]any{
			"scan_id": scan.ID.String(), "number": scan.Number, "mode": scan.Mode,
			"tools": scan.Tools, "upload_id": l.UploadID.String(),
		})
		return audit.Record(ctx, q, now, ev)
	})
	if err != nil {
		return Scan{}, err
	}
	return get(ctx, sqlc.New(s.pool), projectID, id)
}

// uploadUnusable says why an upload cannot be scanned.
func uploadUnusable(ctx context.Context, q *sqlc.Queries, projectID, uploadID uuid.UUID) error {
	st, err := q.GetUploadScanState(ctx, sqlc.GetUploadScanStateParams{ProjectID: projectID, ID: uploadID})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrUploadNotFound
	case err != nil:
		return err
	case st.Status == "rejected" || st.FilesDeleted:
		return ErrUploadUnavailable
	case st.Scanned:
		return ErrUploadUsed
	}
	// The row changed between the two queries; cannot happen under the
	// project lock, but never report success.
	return ErrUploadUnavailable
}

// viewer checks that p may read the project.
func viewer(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) error {
	a, err := projects.CheckAccess(ctx, q, p, projectID)
	if err != nil {
		return err
	}
	if !a.Allows(projects.RoleViewer) {
		return projects.ErrForbidden
	}
	return nil
}

// Filter selects scans. Each one must match every field set.
type Filter struct {
	// Statuses matches any of them.
	Statuses   []Status
	LaunchedBy *uuid.UUID
	// Limit and Offset choose the page.
	Limit, Offset int32
}

// User is who launched a scan.
type User struct {
	ID       uuid.UUID
	Username string
}

// Page is what a Filter selects, newest first.
type Page struct {
	Scans []Scan
	// Total counts what matches the filter, and Projects the projects of
	// those.
	Total, Projects int64
	// Launchers launched the scans of the project, or of every project
	// listed, without a filter.
	Launchers []User
}

// List returns a page of the project's scans.
func (s *Service) List(ctx context.Context, p auth.Principal, projectID uuid.UUID, f Filter) (Page, error) {
	return s.list(ctx, p, &projectID, f)
}

// ListAll returns a page of the scans of every project p can see and is not
// archived, or of one of them, archived or not.
func (s *Service) ListAll(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f Filter) (Page, error) {
	return s.list(ctx, p, projectID, f)
}

func (s *Service) list(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f Filter) (Page, error) {
	var statuses []string // nil: no filter
	for _, st := range f.Statuses {
		statuses = append(statuses, string(st))
	}
	var out Page
	// One snapshot, so that the page, the totals and the people agree.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if projectID != nil {
			if err := viewer(ctx, q, p, *projectID); err != nil {
				return err
			}
		}
		rows, err := q.ListScans(ctx, sqlc.ListScansParams{
			UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID, Statuses: statuses, LaunchedBy: f.LaunchedBy, Lim: f.Limit, Off: f.Offset,
		})
		if err != nil {
			return err
		}
		n, err := q.CountScans(ctx, sqlc.CountScansParams{
			UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID, Statuses: statuses, LaunchedBy: f.LaunchedBy,
		})
		if err != nil {
			return err
		}
		launchers, err := q.ListScanLaunchers(ctx, sqlc.ListScanLaunchersParams{UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID})
		if err != nil {
			return err
		}
		out = Page{Scans: make([]Scan, 0, len(rows)), Total: n.Total, Projects: n.Projects, Launchers: make([]User, 0, len(launchers))}
		for _, u := range launchers {
			out.Launchers = append(out.Launchers, User{ID: u.ID, Username: u.Username})
		}
		ids := make([]uuid.UUID, 0, len(rows))
		for _, r := range rows {
			scan := fromRow(r.Scan, r.LaunchedByUsername, r.CancelledByUsername, r.UploadFileName)
			scan.CodeDeletedAt, scan.ProjectName = r.UploadFilesDeletedAt, r.ProjectName
			out.Scans = append(out.Scans, scan)
			ids = append(ids, r.Scan.ID)
		}
		return attachJobs(ctx, q, out.Scans, ids)
	})
	if err != nil {
		return Page{}, err
	}
	return out, nil
}

// Get returns one scan of the project with its jobs.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (Scan, error) {
	q := sqlc.New(s.pool)
	if err := viewer(ctx, q, p, projectID); err != nil {
		return Scan{}, err
	}
	return get(ctx, q, projectID, id)
}

func get(ctx context.Context, q *sqlc.Queries, projectID, id uuid.UUID) (Scan, error) {
	r, err := q.GetScan(ctx, sqlc.GetScanParams{ProjectID: projectID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return Scan{}, ErrNotFound
	}
	if err != nil {
		return Scan{}, err
	}
	s := fromRow(r.Scan, r.LaunchedByUsername, r.CancelledByUsername, r.UploadFileName)
	s.CodeDeletedAt = r.UploadFilesDeletedAt
	out := []Scan{s}
	if err := attachJobs(ctx, q, out, []uuid.UUID{id}); err != nil {
		return Scan{}, err
	}
	return out[0], nil
}

// Cancel cancels a queued or running scan and audits it. Its unfinished
// jobs are cancelled; the worker running one notices and stops it. p must
// be an Analyst, Manager or admin. Archived projects are allowed: stopping
// work changes nothing else.
func (s *Service) Cancel(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) (Scan, error) {
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		status, err := q.LockScan(ctx, sqlc.LockScanParams{ProjectID: projectID, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if Status(status) != StatusQueued && Status(status) != StatusRunning {
			return ErrScanFinished
		}
		now := s.now()
		if _, err := q.CancelScan(ctx, sqlc.CancelScanParams{ID: id, CancelledBy: &p.UserID, Now: now}); err != nil {
			return err
		}
		if err := q.CancelScanJobs(ctx, sqlc.CancelScanJobsParams{ScanID: id, Now: now}); err != nil {
			return err
		}
		scan, err := q.GetScan(ctx, sqlc.GetScanParams{ProjectID: projectID, ID: id})
		if err != nil {
			return err
		}
		ev := projects.AuditEvent(p, a, audit.ActionScanCancelled, meta, map[string]any{
			"scan_id": id.String(), "number": scan.Scan.Number,
		})
		return audit.Record(ctx, q, now, ev)
	})
	if err != nil {
		return Scan{}, err
	}
	return get(ctx, sqlc.New(s.pool), projectID, id)
}

func fromRow(r sqlc.Scan, launchedBy string, cancelledBy *string, fileName string) Scan {
	return Scan{
		ID: r.ID, ProjectID: r.ProjectID, Number: r.Number, Mode: r.Mode, Status: Status(r.Status),
		FailReason: r.FailReason, UploadID: r.UploadID, UploadFileName: fileName, Tools: r.Tools,
		LaunchedBy: r.LaunchedBy, LaunchedByUsername: launchedBy,
		CancelledBy: r.CancelledBy, CancelledByUsername: cancelledBy,
		CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt,
	}
}

func attachJobs(ctx context.Context, q *sqlc.Queries, scans []Scan, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.ListScanJobs(ctx, ids)
	if err != nil {
		return err
	}
	byScan := make(map[uuid.UUID][]Job, len(ids))
	for _, j := range rows {
		job := Job{
			Tool: j.Tool, Status: Status(j.Status), FailReason: j.FailReason, Findings: j.Findings,
			StartedAt: j.StartedAt, FinishedAt: j.FinishedAt,
			Manifests: j.Manifests, DatabaseUpdatedAt: j.DatabaseUpdatedAt,
		}
		if j.FilesScanned != nil && j.FilesSkipped != nil && j.FilesErrored != nil {
			job.Files = &Files{Scanned: int(*j.FilesScanned), Skipped: int(*j.FilesSkipped), Errored: int(*j.FilesErrored)}
		}
		byScan[j.ScanID] = append(byScan[j.ScanID], job)
	}
	for i := range scans {
		scans[i].Jobs = byScan[scans[i].ID]
		if scans[i].Jobs == nil {
			scans[i].Jobs = []Job{}
		}
	}
	return nil
}
