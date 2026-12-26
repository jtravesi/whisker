// Package scans implements the scan lifecycle of F-004 (F-011 partial):
// launching a scan on an upload or on a target (F-007), one sandboxed job per
// tool, cancelling, and the history the API lists.
//
// The api side (Service) records scans and their jobs; it never touches
// Docker (SEC-12). The worker side (Scheduler) claims jobs from the
// scan_jobs table, runs each tool through the job runner and settles the
// scan when its last job ends.
package scans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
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

// Scan modes. ModeSAST analyses the code of an upload, ModeBlackBox a target
// without credentials, ModeGrayBox a target as one of its test users (F-008),
// and ModeWhiteBox an upload and a target together, with or without a test user
// (F-009).
const (
	ModeSAST     = "sast"
	ModeBlackBox = "black_box"
	ModeGrayBox  = "gray_box"
	ModeWhiteBox = "white_box"
)

// Modes lists them.
var Modes = []string{ModeSAST, ModeBlackBox, ModeGrayBox, ModeWhiteBox}

// Intensities of a scan of a target.
const (
	IntensityPassive = "passive"
	IntensityFull    = "full"
)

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
	// Of scans of a target.
	JobFailUnreachable = "target_unreachable"
	JobFailCertificate = "invalid_certificate"
	JobFailAddress     = "address_not_allowed"
	// JobFailSignIn and JobFailSession are only for gray box scans (F-008).
	JobFailSignIn  = "sign_in_failed"
	JobFailSession = "session_lost"
)

// Reasons why a gray box scan could not sign in that are not the engine's:
// something that happened since it was launched.
const (
	ReasonExpired    engine.Reason = "certificate_expired"
	ReasonUnreadable engine.Reason = "credentials_unreadable"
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
	// ErrInvalid: bad mode or tool list, or what another mode needs.
	ErrInvalid = errors.New("invalid scan request")
	// ErrNotConfirmed: a full scan can change data in the target, and the
	// person did not accept it.
	ErrNotConfirmed = errors.New("a full scan needs a confirmation")
	// ErrLoginTest: the last login test of the test user did not pass, or there
	// is none.
	ErrLoginTest = errors.New("the login test of the test user has not passed")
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
	ProjectName string
	Number      int32
	Mode        string
	Status      Status
	FailReason  *string
	// Target and Intensity are set for scans of a target, and the upload for
	// those of code. ModeWhiteBox has both. TestUser is for ModeGrayBox and, if
	// it signs in, ModeWhiteBox.
	Target         *TargetCopy
	Intensity      string
	TestUser       *TestUser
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

// TestUser is who a scan signs in as, as it was at launch.
type TestUser struct {
	ID           uuid.UUID
	Name, Method string
}

// TargetCopy is the target of a scan as it was at launch: later changes to it
// do not affect the scan.
type TargetCopy struct {
	ID                 uuid.UUID     `json:"-"`
	Name               string        `json:"name"`
	StartURL           string        `json:"start_url"`
	Scope              scope.Scope   `json:"scope"`
	MaxRequestsPerSec  int           `json:"max_requests_per_second"`
	AcceptInvalidCerts bool          `json:"accept_invalid_certificates"`
	Authorisation      Authorisation `json:"authorisation"`
	// SignInRequests are those that the login test recorded, for a passive scan
	// with a test user: a change to the target deletes the test.
	SignInRequests []gateway.Request `json:"sign_in_requests,omitempty"`
}

// Authorisation is the one that a scan used (SEC-03). It is also a copy: the
// original goes with its target.
type Authorisation struct {
	ID         uuid.UUID `json:"id"`
	Reference  string    `json:"reference"`
	RecordedBy User      `json:"recorded_by"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Requests counts those of a scan of a target.
type Requests struct{ Sent, Blocked int64 }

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
	// FlowsIncomplete: Opengrep did not follow values between files.
	FlowsIncomplete bool
	// Routes are the totals of the routes of the code, without the list.
	Routes *Routes
	// Partial: it ran out of time or lost its session, and Findings are what it
	// had until then.
	Partial bool
	// Of scans of a target: the phase is the last one, and the figures are
	// those so far.
	Phase    *string
	URLs     *int32
	Requests *Requests
	// StartError is the status code of the start URL, if it only gave errors.
	StartError *int32
	// Session is how the one of a gray box scan goes, or how it ended, and
	// SignIn why it could not sign in.
	Session    *engine.Session
	SignIn     *engine.Result
	StartedAt  *time.Time
	FinishedAt *time.Time
}

// Launch is a request to launch a scan.
type Launch struct {
	Mode string
	// UploadID is for ModeSAST and ModeWhiteBox. The rest, but Tools, is for
	// scans of targets. ModeGrayBox needs TestUserID, and in ModeWhiteBox it is
	// optional.
	UploadID   *uuid.UUID
	TargetID   *uuid.UUID
	TestUserID *uuid.UUID
	// TargetVersion and TestUserVersion are those the person saw; nil accepts
	// any.
	TargetVersion   *int32
	TestUserVersion *int32
	Intensity       string
	// AcceptChanges: the person accepts that data in the target may change.
	AcceptChanges bool
	Tools         []string
}

// Config holds the api side's settings.
type Config struct {
	// Available lists the tools the worker runs on code, and OnTargets those
	// it runs on targets. A scan asking for any other is refused.
	Available, OnTargets []string
	// Correlated are the tools that a white box scan always runs (F-009).
	Correlated []string
	// TargetTimeLimit is how long a scan of a target may take.
	TargetTimeLimit time.Duration
	// NeedDatabase lists the tools that need the vulnerability database:
	// refused until there is one (F-005).
	NeedDatabase []string
	// Box only checks that the credentials of a test user can be read. Without
	// it there are no gray box scans.
	Box *secrets.Box
}

// ToolInfo is a tool the server knows, and whether a scan can use it now.
type ToolInfo struct {
	Name string
	// Mode of the scans it is for, and whether they need it.
	Mode     string
	Required bool
	// DatabaseMissing: it waits for the first vulnerability database.
	DatabaseMissing bool
	// DatabaseUpdatedAt is the database's publication date, for tools
	// that use it.
	DatabaseUpdatedAt *time.Time
	// TimeLimit of the scans of targets.
	TimeLimit time.Duration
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

// available returns the tools for scans of a mode.
func (s *Service) available(mode string) []string {
	switch mode {
	case ModeSAST:
		return s.cfg.Available
	case ModeWhiteBox:
		return slices.Concat(s.cfg.Available, s.cfg.OnTargets)
	}
	return s.cfg.OnTargets
}

func (s *Service) validate(l Launch) error {
	if !slices.Contains(Modes, l.Mode) {
		return ErrInvalid
	}
	onCode, onTarget := l.Mode == ModeSAST || l.Mode == ModeWhiteBox, l.Mode != ModeSAST
	if (l.UploadID != nil) != onCode || (l.TargetID != nil) != onTarget {
		return ErrInvalid
	}
	if onTarget {
		if l.Intensity != IntensityPassive && l.Intensity != IntensityFull {
			return ErrInvalid
		}
	} else if l.TargetVersion != nil || l.Intensity != "" || l.AcceptChanges {
		return ErrInvalid
	}
	if l.TestUserID == nil {
		if l.Mode == ModeGrayBox || l.TestUserVersion != nil {
			return ErrInvalid
		}
	} else if l.Mode != ModeGrayBox && l.Mode != ModeWhiteBox || s.cfg.Box == nil {
		return ErrInvalid
	}
	if len(l.Tools) == 0 || len(l.Tools) > MaxTools {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(l.Tools))
	for _, t := range l.Tools {
		if seen[t] {
			return ErrInvalid
		}
		seen[t] = true
	}
	if l.Mode == ModeWhiteBox && slices.ContainsFunc(s.cfg.Correlated, func(t string) bool { return !seen[t] }) {
		return ErrInvalid
	}
	available := s.available(l.Mode)
	for _, t := range l.Tools {
		if !slices.Contains(available, t) {
			return ErrToolUnavailable
		}
	}
	if l.Intensity == IntensityFull && !l.AcceptChanges {
		return ErrNotConfirmed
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
	var out []ToolInfo
	for _, mode := range Modes {
		for _, name := range s.available(mode) {
			t := ToolInfo{Name: name, Mode: mode, Required: mode == ModeWhiteBox && slices.Contains(s.cfg.Correlated, name)}
			if slices.Contains(s.cfg.NeedDatabase, name) {
				t.DatabaseMissing, t.DatabaseUpdatedAt = updated == nil, updated
			}
			if slices.Contains(s.cfg.OnTargets, name) {
				t.TimeLimit = s.cfg.TargetTimeLimit
			}
			out = append(out, t)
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

// Launch records a scan on one of the project's uploads or targets, or on one
// of each, with one queued job per tool, and audits it. p must be an Analyst, Manager or admin
// and the project active, both checked under the project lock.
//
// An upload is marked as used in the same transaction: one upload, one scan
// (F-003). One still being extracted is accepted; its jobs wait for it. A
// target must be authorised and its private addresses approved, and the scan
// keeps a copy of it (F-007). The test user of a scan must be able to sign in
// and have passed its login test (F-008).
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
		params := sqlc.CreateScanParams{ID: uuid.New(), ProjectID: projectID, Mode: l.Mode, Tools: l.Tools, LaunchedBy: p.UserID, Now: now}
		details := map[string]any{}
		if l.UploadID != nil {
			if err := useUpload(ctx, q, &params, l, details); err != nil {
				return err
			}
		}
		if l.TargetID != nil {
			if err := s.useTarget(ctx, q, &params, l, details); err != nil {
				return err
			}
		}
		if params.Number, err = q.NextScanNumber(ctx, projectID); err != nil {
			return err
		}
		scan, err := q.CreateScan(ctx, params)
		if err != nil {
			return err
		}
		for _, t := range l.Tools {
			if err := q.CreateScanJob(ctx, sqlc.CreateScanJobParams{ScanID: scan.ID, Tool: t, Now: now}); err != nil {
				return err
			}
		}
		id = scan.ID
		details["scan_id"], details["number"], details["mode"], details["tools"] = scan.ID.String(), scan.Number, scan.Mode, scan.Tools
		ev := projects.AuditEvent(p, a, audit.ActionScanLaunched, meta, details)
		return audit.Record(ctx, q, now, ev)
	})
	if err != nil {
		return Scan{}, err
	}
	return get(ctx, sqlc.New(s.pool), projectID, id)
}

// useUpload marks the upload as used and puts it in the scan. It adds what the
// audit log says about it to details.
func useUpload(ctx context.Context, q *sqlc.Queries, scan *sqlc.CreateScanParams, l Launch, details map[string]any) error {
	if _, err := q.MarkUploadScanned(ctx, sqlc.MarkUploadScannedParams{ProjectID: scan.ProjectID, ID: *l.UploadID, Now: scan.Now}); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return uploadUnusable(ctx, q, scan.ProjectID, *l.UploadID)
	}
	scan.UploadID = l.UploadID
	details["upload_id"] = l.UploadID.String()
	return nil
}

// useTarget is useUpload for a target, which it copies.
func (s *Service) useTarget(ctx context.Context, q *sqlc.Queries, scan *sqlc.CreateScanParams, l Launch, details map[string]any) error {
	t, err := targets.Load(ctx, q, scan.ProjectID, *l.TargetID)
	if err != nil {
		return err
	}
	if l.TargetVersion != nil && *l.TargetVersion != t.Version {
		return targets.ErrChanged
	}
	if err := t.Scannable(); err != nil {
		return err
	}
	auth := t.Authorisation
	target := TargetCopy{
		Name: t.Name, StartURL: t.StartURL, Scope: t.Scope, MaxRequestsPerSec: t.MaxRequestsPerSec, AcceptInvalidCerts: t.AcceptInvalidCerts,
		Authorisation: Authorisation{
			ID: auth.ID, Reference: auth.Reference, RecordedBy: User(auth.RecordedBy), RecordedAt: auth.RecordedAt,
		},
	}
	details["target_id"], details["target_name"] = t.ID.String(), t.Name
	details["intensity"], details["authorisation_id"] = l.Intensity, auth.ID.String()
	if l.TestUserID != nil {
		u, err := s.useTestUser(ctx, q, t, *l.TestUserID, scan.Now)
		if err != nil {
			return err
		}
		if l.TestUserVersion != nil && *l.TestUserVersion != u.Version {
			return testusers.ErrChanged
		}
		if l.Intensity == IntensityPassive {
			if target.SignInRequests, err = testusers.SignInRequests(ctx, q, u.ID); err != nil {
				return err
			}
		}
		scan.TestUserID, scan.TestUserName, scan.TestUserMethod = &u.ID, &u.Name, new(string(u.Method))
		details["test_user_id"], details["test_user_name"], details["method"] = u.ID.String(), u.Name, string(u.Method)
	} else {
		target.Scope.SignIn = nil // it does not sign in
	}
	scan.Target, err = json.Marshal(target)
	scan.TargetID, scan.Intensity = &t.ID, &l.Intensity
	return err
}

// useTestUser returns a test user that a scan can sign in as now. While the
// scan waits or runs, nobody can change it or test it.
func (s *Service) useTestUser(ctx context.Context, q *sqlc.Queries, t targets.Target, id uuid.UUID, now time.Time) (testusers.TestUser, error) {
	u, err := testusers.Load(ctx, q, s.cfg.Box, t.ID, id, now)
	if err != nil {
		return testusers.TestUser{}, err
	}
	if err := t.SignInReady(); err != nil {
		return testusers.TestUser{}, err
	}
	if err := u.Ready(t.StartURL, t.Scope, now); err != nil {
		return testusers.TestUser{}, err
	}
	if u.LastTest == nil || u.LastTest.Status != string(engine.Passed) {
		return testusers.TestUser{}, ErrLoginTest
	}
	return u, nil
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
	// Statuses and Modes match any of them.
	Statuses   []Status
	Modes      []string
	LaunchedBy *uuid.UUID
	TargetID   *uuid.UUID
	// Limit and Offset choose the page.
	Limit, Offset int32
}

// User is a person named in a scan.
type User struct {
	ID       uuid.UUID `json:"id"`
	Username string    `json:"username"`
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
			UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID, Statuses: statuses, Modes: f.Modes, LaunchedBy: f.LaunchedBy, TargetID: f.TargetID, Lim: f.Limit, Off: f.Offset,
		})
		if err != nil {
			return err
		}
		n, err := q.CountScans(ctx, sqlc.CountScansParams{
			UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID, Statuses: statuses, Modes: f.Modes, LaunchedBy: f.LaunchedBy, TargetID: f.TargetID,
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
			scan, err := fromRow(r.Scan, r.LaunchedByUsername, r.CancelledByUsername, r.UploadFileName)
			if err != nil {
				return err
			}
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
	s, err := fromRow(r.Scan, r.LaunchedByUsername, r.CancelledByUsername, r.UploadFileName)
	if err != nil {
		return Scan{}, err
	}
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

func fromRow(r sqlc.Scan, launchedBy string, cancelledBy, fileName *string) (Scan, error) {
	s := Scan{
		ID: r.ID, ProjectID: r.ProjectID, Number: r.Number, Mode: r.Mode, Status: Status(r.Status),
		FailReason: r.FailReason, Tools: r.Tools,
		LaunchedBy: r.LaunchedBy, LaunchedByUsername: launchedBy,
		CancelledBy: r.CancelledBy, CancelledByUsername: cancelledBy,
		CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt,
	}
	if r.UploadID != nil && fileName != nil {
		s.UploadID, s.UploadFileName = *r.UploadID, *fileName
	}
	if r.TargetID != nil && r.Intensity != nil {
		t, err := targetCopy(*r.TargetID, r.Target)
		if err != nil {
			return Scan{}, err
		}
		s.Target, s.Intensity = &t, *r.Intensity
	}
	if r.TestUserID != nil && r.TestUserName != nil && r.TestUserMethod != nil {
		s.TestUser = &TestUser{ID: *r.TestUserID, Name: *r.TestUserName, Method: *r.TestUserMethod}
	}
	return s, nil
}

func targetCopy(id uuid.UUID, stored []byte) (TargetCopy, error) {
	t := TargetCopy{ID: id}
	if err := json.Unmarshal(stored, &t); err != nil {
		return TargetCopy{}, fmt.Errorf("target of a scan: %w", err)
	}
	return t, nil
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
			FlowsIncomplete: j.FlowsIncomplete,
			Partial:         j.Partial, Phase: j.Phase, URLs: j.Urls, StartError: j.StartError,
		}
		if j.Session != nil {
			if err := json.Unmarshal(j.Session, &job.Session); err != nil {
				return fmt.Errorf("session of a scan: %w", err)
			}
		}
		if j.SignIn != nil {
			if err := json.Unmarshal(j.SignIn, &job.SignIn); err != nil {
				return fmt.Errorf("sign-in problem of a scan: %w", err)
			}
		}
		if j.RequestsSent != nil && j.RequestsBlocked != nil {
			job.Requests = &Requests{Sent: *j.RequestsSent, Blocked: *j.RequestsBlocked}
		}
		if j.RoutesTotal != nil && j.RoutesResolved != nil {
			job.Routes = &Routes{Total: int(*j.RoutesTotal), Resolved: int(*j.RoutesResolved), Partial: j.RoutesPartial}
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

// Blocked is a group of equal requests that the scope-gateway did not let
// through. All of it comes from the scanned application (SEC-16).
type Blocked struct {
	// Method is empty if the request could not be read.
	Method string
	// URL has no credentials or query string.
	URL    string
	Reason string
	Count  int64
}

// BlockedPage is a page of them.
type BlockedPage struct {
	Requests []Blocked
	// Total counts the groups with the reasons asked for, and Reasons are
	// those of all the groups.
	Total   int64
	Reasons []string
}

// BlockedRequests returns the requests of a scan that were blocked, with any
// of the reasons, or all of them. A scan of code has none.
func (s *Service) BlockedRequests(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, reasons []string, limit, offset int32) (BlockedPage, error) {
	out := BlockedPage{Requests: []Blocked{}, Reasons: []string{}}
	if len(reasons) == 0 {
		reasons = nil // no filter
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if err := viewer(ctx, q, p, projectID); err != nil {
			return err
		}
		ok, err := q.ScanInProject(ctx, sqlc.ScanInProjectParams{ProjectID: projectID, ID: id})
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		counts, err := q.CountBlockedRequests(ctx, id)
		if err != nil {
			return err
		}
		for _, c := range counts {
			out.Reasons = append(out.Reasons, c.Reason)
			if reasons == nil || slices.Contains(reasons, c.Reason) {
				out.Total += c.Groups
			}
		}
		rows, err := q.ListBlockedRequests(ctx, sqlc.ListBlockedRequestsParams{ScanID: id, Reasons: reasons, Lim: limit, Off: offset})
		if err != nil {
			return err
		}
		for _, r := range rows {
			out.Requests = append(out.Requests, Blocked{Method: r.Method, URL: r.Url, Reason: r.Reason, Count: r.Count})
		}
		return nil
	})
	if err != nil {
		return BlockedPage{}, err
	}
	return out, nil
}
