// Package findings serves vulnerabilities (F-011): those of a project or of
// every project the caller can see, most severe first, and one with its
// occurrences. Every read checks what the caller may see (SEC-30, SEC-31).
package findings

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

var (
	// ErrNotFound: no such vulnerability in this project.
	ErrNotFound = errors.New("vulnerability not found")
	// ErrInvalidQuery: the search is not text.
	ErrInvalidQuery = errors.New("invalid search")
	// ErrScanNeedsProject: a scan was given without its project.
	ErrScanNeedsProject = errors.New("a scan needs its project")
	// ErrScanNotFound: no such scan in this project.
	ErrScanNotFound = errors.New("scan not found")
)

// Severity is the qualitative rating of a CVSS score.
type Severity string

// Severities, the same for CVSS 3.1 and 4.0.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityNone     Severity = "none"
)

// Rating returns the qualitative rating of a CVSS 3.1 or 4.0 score.
func Rating(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityNone
}

// Score is a CVSS vector and its score.
type Score struct {
	Vector string
	Score  float64
	// Estimated: the source did not publish this version (F-013).
	Estimated bool
}

// OWASP is an OWASP Top 10:2025 category.
type OWASP struct {
	ID   string
	Name string
}

// Finding is one stored finding, with the severity the project displays.
type Finding struct {
	ID          uuid.UUID
	ScanID      uuid.UUID
	Category    string
	Tool        string
	ToolVersion string
	RuleID      string
	Title       string
	Description string
	CWE         []int
	OWASP       *OWASP
	CVSS31      Score
	CVSS40      Score
	Severity    Severity
	Confidence  string
	File        string
	// Lines are nil for dependencies; columns and Snippet for all but
	// code. Snippet is code from the scanned project: plain text (SEC-16).
	StartLine, StartCol, EndLine, EndCol *int32
	Snippet                              *string
	Dependency                           *Dependency
	// SecretType is set for secrets, whose value is never stored.
	SecretType *string
	CreatedAt  time.Time
}

// Dependency is the vulnerable package of a dependency finding.
type Dependency struct {
	Package, InstalledVersion, Ecosystem string
	// FixedVersion is nil when no version fixes it.
	FixedVersion *string
}

// Service implements the findings API.
type Service struct {
	pool *pgxpool.Pool
}

// NewService returns the findings service.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// cvss31 is the CVSS version of projects that do not display 4.0.
const cvss31 = "3.1"

// viewer checks that p may read the project and returns the CVSS version
// it displays.
func viewer(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) (bool, error) {
	a, err := projects.CheckAccess(ctx, q, p, projectID)
	if err != nil {
		return false, err
	}
	if !a.Allows(projects.RoleViewer) {
		return false, projects.ErrForbidden
	}
	v, err := q.GetProjectCVSSVersion(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, projects.ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return v == cvss31, nil
}

// Statuses of a vulnerability (F-012).
const (
	StatusOpen          = "open"
	StatusConfirmed     = "confirmed"
	StatusFalsePositive = "false-positive"
	StatusAcceptedRisk  = "accepted-risk"
	StatusFixed         = "fixed"
)

// Statuses has all of them.
var Statuses = []string{StatusOpen, StatusConfirmed, StatusFalsePositive, StatusAcceptedRisk, StatusFixed}

// MaxOccurrences bounds the occurrences returned with a vulnerability.
const MaxOccurrences = 100

// MaxHistory bounds the history entries returned with a vulnerability.
const MaxHistory = 100

// User is who did something, disabled or not.
type User struct {
	ID                    uuid.UUID
	Username, DisplayName string
}

// Kinds of history entry.
const (
	HistoryFound    = "found"
	HistoryStatus   = "status"
	HistoryComment  = "comment"
	HistoryEdited   = "edited"
	HistoryRestored = "restored"
)

// HistoryEntry is something that happened to a vulnerability.
type HistoryEntry struct {
	Kind string
	At   time.Time
	// User did it or, when nil, Scan caused it.
	User *User
	Scan *ScanRef
	// From and To are set for status changes.
	From, To *string
	// Comment is text a user wrote (SEC-16).
	Comment *string
	// Text is which text was edited or restored.
	Text *string
}

// Comment is a comment with its author.
type Comment struct {
	Text string
	User User
	At   time.Time
}

// ScanRef names a scan of the project.
type ScanRef struct {
	ID     uuid.UUID
	Number int32
}

// Project is the project of a listed vulnerability.
type Project struct {
	ID                uuid.UUID
	Name, CVSSVersion string
}

// Vulnerability is one issue of a project, across scans.
type Vulnerability struct {
	ID uuid.UUID
	// Project has only its ID outside lists.
	Project Project
	Status  string
	// New: the newest finished scan is the first that found it.
	New         bool
	First, Last ScanRef
	// Lead is the finding of its last scan with the highest score in the
	// CVSS version the project displays.
	Lead Finding
	// CWE has those of all its findings in that scan, the lead's first.
	CWE []int
	// Title and Description are those people wrote or, by default, the
	// lead's.
	Title, Description string
}

// Advisory is one CVE or advisory of a vulnerable dependency.
type Advisory struct {
	ID             string
	CVSS31, CVSS40 Score
	Severity       Severity
	FixedVersion   *string
}

// Occurrence is a scan that found a vulnerability.
type Occurrence struct {
	Scan    ScanRef
	New     bool
	Finding Finding
}

// Detail is a vulnerability with everything its page shows.
type Detail struct {
	Vulnerability
	// Advisories is empty for anything but dependencies.
	Advisories []Advisory
	// Occurrences are the newest MaxOccurrences of OccurrencesTotal.
	Occurrences      []Occurrence
	OccurrencesTotal int64
	// StatusComment is the latest comment since it has its status, or nil.
	StatusComment *Comment
	// History are the newest MaxHistory entries of HistoryTotal.
	History      []HistoryEntry
	HistoryTotal int64
	// Texts has every one of TextFields. TextsVersion changes with each edit.
	Texts        map[string]Text
	TextsVersion int32
}

// snapshot runs fn in one snapshot, so what it reads agrees.
func (s *Service) snapshot(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return fn(sqlc.New(tx))
	})
}

// read is snapshot, once p is known to be able to read the project. by31 is whether the project displays CVSS 3.1.
func (s *Service) read(ctx context.Context, p auth.Principal, projectID uuid.UUID, fn func(q *sqlc.Queries, by31 bool) error) error {
	return s.snapshot(ctx, func(q *sqlc.Queries) error {
		by31, err := viewer(ctx, q, p, projectID)
		if err != nil {
			return err
		}
		return fn(q, by31)
	})
}

// Filter selects vulnerabilities. Each one must match every field set.
type Filter struct {
	// ScanID keeps what that scan found. It needs a project.
	ScanID *uuid.UUID
	// Query is text in the title, path, package, or any rule ID, CVE or
	// advisory.
	Query string
	// Severity and CVSS are in the version the project displays.
	Severity *Severity
	CVSS     *Range
	// Status is a status, StatusActive or StatusAll. Empty: active, or all
	// with ScanID.
	Status         string
	Category, Tool *string
	CWE            *int32
	// OWASP is a category ID, e.g. "A05:2025".
	OWASP *string
	New   bool
	// Limit and Offset choose the page.
	Limit, Offset int32
}

// Groups of statuses, in a Filter.
const (
	// StatusActive is open and confirmed: what is still to be solved.
	StatusActive = "active"
	StatusAll    = "all"
)

// Range is a range of CVSS scores, both ends included. Scores have one
// decimal.
type Range struct{ Min, Max float64 }

var allScores = Range{0, 10}

// severityScores are the scores of each rating, as in Rating.
var severityScores = map[Severity]Range{
	SeverityCritical: {9.0, 10}, SeverityHigh: {7.0, 8.9}, SeverityMedium: {4.0, 6.9}, SeverityLow: {0.1, 3.9}, SeverityNone: {0, 0},
}

// Page is what a Filter selects.
type Page struct {
	Vulnerabilities []Vulnerability
	// Total counts what matches the filter.
	Total int64
	// Projects counts the projects of those, and CVSSVersions has the
	// versions they display.
	Projects     int64
	CVSSVersions []string
	// Severities counts what matches it without its Severity.
	Severities map[Severity]int64
	// CWEs are those of all the vulnerabilities of the project, or of every
	// project listed, without a filter.
	CWEs []int32
}

// List returns a page of the project's vulnerabilities, most severe first
// in the CVSS version the project displays.
func (s *Service) List(ctx context.Context, p auth.Principal, projectID uuid.UUID, f Filter) (Page, error) {
	return s.list(ctx, p, &projectID, f)
}

// ListAll returns a page of the vulnerabilities of every project p can see
// and is not archived, or of one of them, archived or not. Each one is rated
// in the CVSS version of its project.
func (s *Service) ListAll(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f Filter) (Page, error) {
	return s.list(ctx, p, projectID, f)
}

func (s *Service) list(ctx context.Context, p auth.Principal, projectID *uuid.UUID, f Filter) (Page, error) {
	if !utf8.ValidString(f.Query) || strings.ContainsRune(f.Query, 0) {
		// PostgreSQL text holds neither.
		return Page{}, ErrInvalidQuery
	}
	if f.ScanID != nil && projectID == nil {
		return Page{}, ErrScanNeedsProject
	}
	arg := sqlc.SearchVulnerabilitiesParams{
		UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID,
		ScanID: f.ScanID, OnlyNew: f.New, Category: f.Category, Tool: f.Tool, Owasp: f.OWASP, Cwe: f.CWE,
		MinScore: allScores.Min, MaxScore: allScores.Max, MinSeverity: allScores.Min, MaxSeverity: allScores.Max,
		Lim: f.Limit, Off: f.Offset,
	}
	switch {
	case f.Status == StatusActive, f.Status == "" && f.ScanID == nil:
		arg.Statuses = []string{StatusOpen, StatusConfirmed}
	case f.Status != "" && f.Status != StatusAll:
		arg.Statuses = []string{f.Status}
	}
	if text := strings.TrimSpace(f.Query); text != "" {
		arg.Pattern = new(db.Contains(text))
	}
	if f.CVSS != nil {
		arg.MinScore, arg.MaxScore = f.CVSS.Min, f.CVSS.Max
	}
	if f.Severity != nil {
		r := severityScores[*f.Severity]
		arg.MinSeverity, arg.MaxSeverity = r.Min, r.Max
	}
	var out Page
	err := s.snapshot(ctx, func(q *sqlc.Queries) error {
		var of []uuid.UUID // nil: every project
		if projectID != nil {
			if _, err := viewer(ctx, q, p, *projectID); err != nil {
				return err
			}
			of = []uuid.UUID{*projectID}
		}
		if f.ScanID != nil {
			ok, err := q.ScanInProject(ctx, sqlc.ScanInProjectParams{ProjectID: *projectID, ID: *f.ScanID})
			if err != nil {
				return err
			}
			if !ok {
				return ErrScanNotFound
			}
		}
		if f.New {
			newest, err := q.NewestComparableScans(ctx, of)
			if err != nil {
				return err
			}
			arg.NewestScanIds = newest
		}
		found, err := q.SearchVulnerabilities(ctx, arg)
		if err != nil {
			return err
		}
		rows, err := q.ListVulnerabilities(ctx, found.Ids)
		if err != nil {
			return err
		}
		out = Page{
			Vulnerabilities: make([]Vulnerability, len(rows)), Total: found.Total, Projects: found.Projects, CVSSVersions: found.CvssVersions,
			Severities: map[Severity]int64{
				SeverityCritical: found.Critical, SeverityHigh: found.High, SeverityMedium: found.Medium, SeverityLow: found.Low, SeverityNone: found.None,
			},
		}
		for i, r := range rows {
			out.Vulnerabilities[i] = Vulnerability{
				ID: r.ID, Status: r.Status, Lead: fromRow(r.Finding, r.CvssVersion == cvss31),
				Project: Project{ID: r.ProjectID, Name: r.ProjectName, CVSSVersion: r.CvssVersion},
				Title:   orElse(r.EditedTitle, r.Finding.Title), Description: orElse(r.EditedDescription, r.Finding.Description),
				First: ScanRef{ID: r.FirstScanID, Number: r.FirstScanNumber}, Last: ScanRef{ID: r.LastScanID, Number: r.LastScanNumber},
			}
		}
		if _, err := complete(ctx, q, out.Vulnerabilities); err != nil {
			return err
		}
		out.CWEs, err = q.ListVulnerabilityCWEs(ctx, sqlc.ListVulnerabilityCWEsParams{UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID})
		return err
	})
	if err != nil {
		return Page{}, err
	}
	return out, nil
}

// Get returns one vulnerability of the project.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (Detail, error) {
	var d Detail
	err := s.read(ctx, p, projectID, func(q *sqlc.Queries, by31 bool) error {
		r, err := q.GetVulnerability(ctx, sqlc.GetVulnerabilityParams{ProjectID: projectID, ID: id, ByCvss31: by31})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		texts, err := editedTexts(ctx, q, id, r.Finding)
		if err != nil {
			return err
		}
		vs := []Vulnerability{{
			Title: texts[TextTitle].Text, Description: texts[TextDescription].Text,
			ID: r.ID, Project: Project{ID: projectID}, Status: r.Status, Lead: fromRow(r.Finding, by31),
			First: ScanRef{ID: r.FirstScanID, Number: r.FirstScanNumber}, Last: ScanRef{ID: r.LastScanID, Number: r.LastScanNumber},
		}}
		last, err := complete(ctx, q, vs)
		if err != nil {
			return err
		}
		d.Vulnerability, d.Texts, d.TextsVersion = vs[0], texts, r.TextsVersion
		if d.Lead.Dependency != nil {
			for _, l := range last {
				d.Advisories = append(d.Advisories, advisory(l, by31))
			}
		}
		rows, err := q.ListOccurrences(ctx, sqlc.ListOccurrencesParams{ProjectID: projectID, Fingerprint: r.Fingerprint, Lim: MaxOccurrences})
		if err != nil {
			return err
		}
		for _, o := range rows {
			f := fromRow(o.Finding, by31)
			d.Occurrences = append(d.Occurrences, Occurrence{
				Scan: ScanRef{ID: f.ScanID, Number: o.ScanNumber}, New: d.New && f.ScanID == d.First.ID, Finding: f,
			})
		}
		d.OccurrencesTotal, err = q.CountOccurrences(ctx, sqlc.CountOccurrencesParams{ProjectID: projectID, Fingerprint: r.Fingerprint})
		if err != nil {
			return err
		}
		return addHistory(ctx, q, &d, r.CreatedAt)
	})
	if err != nil {
		return Detail{}, err
	}
	return d, nil
}

// addHistory fills the history of d, first found at the time given, and its
// status comment.
func addHistory(ctx context.Context, q *sqlc.Queries, d *Detail, found time.Time) error {
	events, err := q.ListVulnerabilityEvents(ctx, sqlc.ListVulnerabilityEventsParams{VulnerabilityID: d.ID, Lim: MaxHistory})
	if err != nil {
		return err
	}
	for _, e := range events {
		h := HistoryEntry{Kind: e.Kind, At: e.CreatedAt, From: e.FromStatus, To: e.ToStatus, Comment: e.Comment, Text: e.TextField}
		if e.UserID != nil && e.Username != nil && e.DisplayName != nil {
			h.User = &User{ID: *e.UserID, Username: *e.Username, DisplayName: *e.DisplayName}
		}
		if e.ScanID != nil && e.ScanNumber != nil {
			h.Scan = &ScanRef{ID: *e.ScanID, Number: *e.ScanNumber}
		}
		d.History = append(d.History, h)
	}
	n, err := q.CountVulnerabilityEvents(ctx, d.ID)
	if err != nil {
		return err
	}
	d.HistoryTotal = n + 1
	if n < MaxHistory {
		first := d.First
		d.History = append(d.History, HistoryEntry{Kind: HistoryFound, At: found, Scan: &first})
	}
	c, err := q.GetStatusComment(ctx, d.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.Comment != nil {
		d.StatusComment = &Comment{Text: *c.Comment, At: c.CreatedAt, User: User{ID: c.UserID, Username: c.Username, DisplayName: c.DisplayName}}
	}
	return nil
}

// complete fills New and CWE, and returns the findings of the
// vulnerabilities' last scans, highest score first.
func complete(ctx context.Context, q *sqlc.Queries, vs []Vulnerability) ([]sqlc.ListLastFindingsRow, error) {
	if len(vs) == 0 {
		return nil, nil
	}
	var of []uuid.UUID
	for _, v := range vs {
		if !slices.Contains(of, v.Project.ID) {
			of = append(of, v.Project.ID)
		}
	}
	newest, err := q.NewestComparableScans(ctx, of)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(vs))
	byID := make(map[uuid.UUID]*Vulnerability, len(vs))
	for i := range vs {
		v := &vs[i]
		ids[i], byID[v.ID] = v.ID, v
		v.New = slices.Contains(newest, v.First.ID)
		v.CWE = slices.Clone(v.Lead.CWE)
	}
	last, err := q.ListLastFindings(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, l := range last {
		v := byID[l.VulnerabilityID]
		for _, c := range l.Cwe {
			if !slices.Contains(v.CWE, int(c)) {
				v.CWE = append(v.CWE, int(c))
			}
		}
	}
	return last, nil
}

func advisory(l sqlc.ListLastFindingsRow, by31 bool) Advisory {
	a := Advisory{
		ID: l.RuleID, FixedVersion: l.FixedVersion,
		CVSS31: Score{Vector: l.Cvss31Vector, Score: l.Cvss31Score, Estimated: l.Cvss31Estimated},
		CVSS40: Score{Vector: l.Cvss40Vector, Score: l.Cvss40Score, Estimated: l.Cvss40Estimated},
	}
	a.Severity = severity(a.CVSS31, a.CVSS40, by31)
	return a
}

// severity is the rating of the score the project displays.
func severity(v31, v40 Score, by31 bool) Severity {
	if by31 {
		return Rating(v31.Score)
	}
	return Rating(v40.Score)
}

func fromRow(r sqlc.Finding, by31 bool) Finding {
	cwe := make([]int, len(r.Cwe))
	for i, c := range r.Cwe {
		cwe[i] = int(c)
	}
	f := Finding{
		ID: r.ID, ScanID: r.ScanID, Category: r.Category, Tool: r.Tool, ToolVersion: r.ToolVersion, RuleID: r.RuleID,
		Title: r.Title, Description: r.Description, CWE: cwe, Confidence: r.Confidence,
		CVSS31: Score{Vector: r.Cvss31Vector, Score: r.Cvss31Score, Estimated: r.Cvss31Estimated},
		CVSS40: Score{Vector: r.Cvss40Vector, Score: r.Cvss40Score, Estimated: r.Cvss40Estimated},
		File:   r.FilePath, StartLine: r.StartLine, StartCol: r.StartCol,
		EndLine: r.EndLine, EndCol: r.EndCol, Snippet: r.Snippet, SecretType: r.SecretType, CreatedAt: r.CreatedAt,
	}
	if r.Package != nil && r.InstalledVersion != nil && r.Ecosystem != nil {
		f.Dependency = &Dependency{
			Package: *r.Package, InstalledVersion: *r.InstalledVersion, Ecosystem: *r.Ecosystem, FixedVersion: r.FixedVersion,
		}
	}
	f.Severity = severity(f.CVSS31, f.CVSS40, by31)
	if r.Owasp != nil {
		o := OWASP{ID: *r.Owasp}
		if c, ok := taxonomy.OWASP2025().Category(*r.Owasp); ok {
			o.Name = c.Name
		}
		f.OWASP = &o
	}
	return f
}
