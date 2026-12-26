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
	"github.com/jtravesi/whisker/backend/internal/scoring"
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
	// FromSeverity: it published neither, so an estimated score comes from
	// its severity and not from the other version.
	FromSeverity bool
	// Adjusted is set when people changed the vector of a vulnerability.
	Adjusted *Adjustment
}

// Adjustment is who changed the CVSS vector of a vulnerability, and what it
// was (F-013).
type Adjustment struct {
	Original Score
	By       User
	At       time.Time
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
	// File is empty for findings of a target, which have HTTP instead.
	File string
	HTTP *HTTP
	// Lines are nil for dependencies; columns and Snippet for all but
	// code. Snippet is code from the scanned project: plain text (SEC-16).
	StartLine, StartCol, EndLine, EndCol *int32
	Snippet                              *string
	// Context is the code around it, or nil if it is not known.
	Context    *CodeContext
	Dependency *Dependency
	// SecretType is set for secrets, whose value is never stored.
	SecretType *string
	CreatedAt  time.Time
}

// CodeContext is the lines just before and after a code finding's: plain text
// too. Hidden has the numbers of those left empty because the scan found a
// secret in them (SEC-42).
type CodeContext struct {
	Before, After []string
	Hidden        []int32
}

// Flow is how a value gets from a request to a flaw: plain text too.
type Flow struct {
	// Steps start with the source and end with the sink.
	Steps []FlowStep
	// Params of the request that carry it, if they are known.
	Params []FlowParam
}

// FlowStep is a line that the value goes through.
type FlowStep struct {
	Kind, File string
	Line       int32
	Code       string
	// Hidden: the scan found a secret in the line, so Code is empty (SEC-42).
	Hidden bool
}

// FlowParam is a parameter of a request, and the part that it is in.
type FlowParam struct {
	Name, Place string
}

// HTTP is where a scan of a target found something. It comes from the scanned
// application: plain text (SEC-16).
type HTTP struct {
	Method, URL string
	// Param is the parameter, header or cookie, or nil.
	Param *string
}

// Evidence is what shows a finding of a target (F-007): plain text too.
type Evidence struct {
	// FoundAs is the test user that sent the request, or NotSignedIn.
	FoundAs string
	// Text is the part of the response that shows it, or empty.
	Text              string
	Request, Response Message
	// URLs affected, of URLTotal.
	URLs     []string
	URLTotal int32
	// SessionLost: the request was sent while the scan had lost its session.
	SessionLost bool
}

// Message is a request or a response, with its secrets masked.
type Message struct {
	Text string
	// Cut: there was more.
	Cut bool
	// BinaryType and BinarySize describe a body that is not text, if it has
	// one.
	BinaryType string
	BinarySize int64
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
const cvss31 = scoring.Version31

// displayed is the CVSS version a project displays.
func displayed(by31 bool) string {
	if by31 {
		return cvss31
	}
	return scoring.Version40
}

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
	// People adjust and restore scores, and scans end adjustments.
	HistoryScoreAdjusted = "score_adjusted"
	HistoryScoreRestored = "score_restored"
	HistoryScoreEnded    = "score_ended"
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
	// Score is set for the changes of a score.
	Score *ScoreChange
}

// ScoreChange is a change of the CVSS vector in one version.
type ScoreChange struct {
	Version  string
	From, To Score
	// Justification is text a user wrote (SEC-16), when they adjusted it.
	Justification *string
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
	// Project has no name outside lists.
	Project Project
	Status  string
	// New: the newest finished scan of the code, or of its target with one
	// access, is the first of those that found it.
	New bool
	// newIn has those scans.
	newIn []uuid.UUID
	// FoundAs has the test users that found it, by name, if it is of a target.
	// The first one is NotSignedIn if a scan without signing in did.
	FoundAs     []string
	First, Last ScanRef
	// Lead is the finding of its last scan with the highest score in the
	// CVSS version the project displays, before any adjustment.
	Lead Finding
	// CVSS31, CVSS40 and Severity are those people adjusted or, by default,
	// the lead's.
	CVSS31, CVSS40 Score
	Severity       Severity
	// CWE has those of all its findings in that scan, the lead's first.
	CWE []int
	// Title and Description are those people wrote or, by default, the
	// lead's.
	Title, Description string
}

// NotSignedIn takes the place of the name of a test user when a scan found
// something without signing in.
const NotSignedIn = ""

// Advisory is one CVE or advisory of a vulnerable dependency.
type Advisory struct {
	ID             string
	CVSS31, CVSS40 Score
	Severity       Severity
	FixedVersion   *string
}

// Occurrence is a scan that found a vulnerability.
type Occurrence struct {
	Scan ScanRef
	// FoundAs is the test user of the scan, or NotSignedIn.
	FoundAs string
	New     bool
	Finding Finding
}

// Detail is a vulnerability with everything its page shows.
type Detail struct {
	Vulnerability
	// Evidence is the lead's, for findings of a target, or nil.
	Evidence *Evidence
	// Flow is how the value gets to the lead, for findings of code whose rule
	// follows values, or nil.
	Flow *Flow
	// AttackPatterns are the CAPEC ones related to its CWE IDs, the lead's
	// first.
	AttackPatterns []taxonomy.AttackPattern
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

// Filter selects vulnerabilities. Each one must match every field set, and
// any of the values of a field that takes several.
type Filter struct {
	// ScanID keeps what that scan found. It needs a project.
	ScanID *uuid.UUID
	// Query is text in the title, path, URL, package, or any rule ID, CVE or
	// advisory.
	Query string
	// Severities and CVSS are in the version the project displays.
	Severities []Severity
	CVSS       *Range
	// Statuses, when empty, are open and confirmed, or every one with ScanID.
	Statuses          []string
	Categories, Tools []string
	// Modes are those of the scans that found it.
	Modes []string
	// FoundAs has names of test users, and NotSignedIn.
	FoundAs []string
	CWEs    []int32
	// OWASP has category IDs, e.g. "A05:2025".
	OWASP []string
	New   bool
	// Limit and Offset choose the page.
	Limit, Offset int32
}

// Range is a range of CVSS scores, both ends included. Scores have one
// decimal.
type Range struct{ Min, Max float64 }

var allScores = Range{0, 10}

// anyOf returns the values as text or, when there are none, nil: no filter.
func anyOf[T ~string](values []T) []string {
	var out []string
	for _, v := range values {
		out = append(out, string(v))
	}
	return out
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
	// Severities counts what matches it without its Severities.
	Severities map[Severity]int64
	// CWEs are those of all the vulnerabilities of the project, or of every
	// project listed, without a filter.
	CWEs []int32
	// FoundAs has who found all those of the project, as in Vulnerability. It
	// is empty for every project.
	FoundAs []string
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
	for _, text := range append([]string{f.Query}, f.FoundAs...) {
		if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			// PostgreSQL text holds neither.
			return Page{}, ErrInvalidQuery
		}
	}
	if f.ScanID != nil && projectID == nil {
		return Page{}, ErrScanNeedsProject
	}
	arg := sqlc.SearchVulnerabilitiesParams{
		UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID,
		ScanID: f.ScanID, OnlyNew: f.New, Modes: anyOf(f.Modes), FoundAs: anyOf(f.FoundAs),
		Severities: anyOf(f.Severities), Statuses: anyOf(f.Statuses), Categories: anyOf(f.Categories), Tools: anyOf(f.Tools), Owasp: anyOf(f.OWASP),
		MinScore: allScores.Min, MaxScore: allScores.Max,
		Lim: f.Limit, Off: f.Offset,
	}
	if len(f.Statuses) == 0 && f.ScanID == nil {
		arg.Statuses = []string{StatusOpen, StatusConfirmed}
	}
	if len(f.CWEs) > 0 {
		arg.Cwes = f.CWEs
	}
	if text := strings.TrimSpace(f.Query); text != "" {
		arg.Pattern = new(db.Contains(text))
	}
	if f.CVSS != nil {
		arg.MinScore, arg.MaxScore = f.CVSS.Min, f.CVSS.Max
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
			newest, err := newestScans(ctx, q, of)
			if err != nil {
				return err
			}
			arg.NewestOfCode, arg.NewestOfTargets = newest.ofCode, newest.ofTargets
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
		if err != nil || projectID == nil {
			return err
		}
		out.FoundAs, err = q.ListFoundAs(ctx, *projectID)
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
			ID: r.ID, Project: Project{ID: projectID, CVSSVersion: displayed(by31)}, Status: r.Status, Lead: fromRow(r.Finding, by31),
			First: ScanRef{ID: r.FirstScanID, Number: r.FirstScanNumber}, Last: ScanRef{ID: r.LastScanID, Number: r.LastScanNumber},
		}}
		if !r.LastScanFinished {
			// Its secrets may not be known yet, so nor which lines have one.
			vs[0].Lead.Context = nil
		} else if d.Flow, err = flow(ctx, q, r.Finding.ID); err != nil {
			return err
		}
		last, err := complete(ctx, q, vs)
		if err != nil {
			return err
		}
		d.Vulnerability, d.Texts, d.TextsVersion = vs[0], texts, r.TextsVersion
		d.AttackPatterns = taxonomy.CWE().Patterns(d.Lead.CWE, d.CWE)
		if d.Lead.HTTP != nil {
			if d.Evidence, err = evidence(ctx, q, d.Lead.ID); err != nil {
				return err
			}
			d.Evidence.FoundAs = r.LastFoundAs
		}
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
				Scan: ScanRef{ID: f.ScanID, Number: o.ScanNumber}, FoundAs: o.FoundAs, New: slices.Contains(d.newIn, f.ScanID), Finding: f,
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

func flow(ctx context.Context, q *sqlc.Queries, finding uuid.UUID) (*Flow, error) {
	steps, err := q.ListFindingFlow(ctx, finding)
	if err != nil || len(steps) == 0 {
		return nil, err
	}
	params, err := q.ListFindingParams(ctx, finding)
	if err != nil {
		return nil, err
	}
	w := &Flow{}
	for _, s := range steps {
		w.Steps = append(w.Steps, FlowStep{Kind: s.Kind, File: s.FilePath, Line: s.Line, Code: s.Code, Hidden: s.Hidden})
	}
	for _, p := range params {
		w.Params = append(w.Params, FlowParam{Name: p.Name, Place: p.Place})
	}
	return w, nil
}

func evidence(ctx context.Context, q *sqlc.Queries, finding uuid.UUID) (*Evidence, error) {
	e, err := q.GetFindingEvidence(ctx, finding)
	if err != nil {
		return nil, err
	}
	return &Evidence{
		Text:     e.Evidence,
		Request:  Message{Text: e.Request, Cut: e.RequestCut, BinaryType: e.RequestBinaryType, BinarySize: e.RequestBinarySize},
		Response: Message{Text: e.Response, Cut: e.ResponseCut, BinaryType: e.ResponseBinaryType, BinarySize: e.ResponseBinarySize},
		URLs:     e.Urls, URLTotal: e.UrlsTotal, SessionLost: e.SessionLost,
	}, nil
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
		if e.CvssVersion != nil && e.FromVector != nil && e.FromScore != nil && e.ToVector != nil && e.ToScore != nil {
			h.Score = &ScoreChange{
				Version: *e.CvssVersion, Justification: e.Justification,
				From: Score{Vector: *e.FromVector, Score: *e.FromScore}, To: Score{Vector: *e.ToVector, Score: *e.ToScore},
			}
		}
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

// newestIDs are the scans whose new vulnerabilities are marked. A white box scan
// may be the newest of the code and not of its target, or the other way round.
type newestIDs struct{ ofCode, ofTargets []uuid.UUID }

func newestScans(ctx context.Context, q *sqlc.Queries, projects []uuid.UUID) (newestIDs, error) {
	rows, err := q.NewestComparableScans(ctx, projects)
	// Not nil, which would be null in the queries.
	out := newestIDs{ofCode: []uuid.UUID{}, ofTargets: []uuid.UUID{}}
	for _, r := range rows {
		if r.OfCode {
			out.ofCode = append(out.ofCode, r.ID)
		} else {
			out.ofTargets = append(out.ofTargets, r.ID)
		}
	}
	return out, err
}

// complete fills New, FoundAs, CWE and the scores, and returns the findings of the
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
	newest, err := newestScans(ctx, q, of)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(vs))
	byID := make(map[uuid.UUID]*Vulnerability, len(vs))
	for i := range vs {
		v := &vs[i]
		ids[i], byID[v.ID] = v.ID, v
		// Those of targets are new for each access, below.
		if v.Lead.HTTP == nil && slices.Contains(newest.ofCode, v.First.ID) {
			v.newIn = append(v.newIn, v.First.ID)
		}
		v.CWE = slices.Clone(v.Lead.CWE)
	}
	access, err := q.ListVulnerabilityAccess(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, a := range access {
		v := byID[a.VulnerabilityID]
		if slices.Contains(newest.ofTargets, a.FirstScanID) {
			v.newIn = append(v.newIn, a.FirstScanID)
		}
		// A test user that was deleted and added again has the same name.
		if !slices.Contains(v.FoundAs, a.Name) {
			v.FoundAs = append(v.FoundAs, a.Name)
		}
	}
	for i := range vs {
		vs[i].New = len(vs[i].newIn) > 0
	}
	if err := addScores(ctx, q, ids, byID); err != nil {
		return nil, err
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
	}
	a.CVSS31, a.CVSS40 = originals(l.Cvss31Vector, l.Cvss31Score, l.Cvss31Estimated, l.Cvss40Vector, l.Cvss40Score, l.Cvss40Estimated)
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
		StartLine: r.StartLine, StartCol: r.StartCol,
		EndLine: r.EndLine, EndCol: r.EndCol, Snippet: r.Snippet, SecretType: r.SecretType, CreatedAt: r.CreatedAt,
	}
	if r.FilePath != nil {
		f.File = *r.FilePath
	}
	if r.ContextBefore != nil && r.ContextAfter != nil {
		f.Context = &CodeContext{Before: r.ContextBefore, After: r.ContextAfter, Hidden: r.ContextHidden}
	}
	if r.HttpMethod != nil && r.Url != nil {
		f.HTTP = &HTTP{Method: *r.HttpMethod, URL: *r.Url, Param: r.Param}
	}
	if r.Package != nil && r.InstalledVersion != nil && r.Ecosystem != nil {
		f.Dependency = &Dependency{
			Package: *r.Package, InstalledVersion: *r.InstalledVersion, Ecosystem: *r.Ecosystem, FixedVersion: r.FixedVersion,
		}
	}
	f.CVSS31, f.CVSS40 = originals(r.Cvss31Vector, r.Cvss31Score, r.Cvss31Estimated, r.Cvss40Vector, r.Cvss40Score, r.Cvss40Estimated)
	f.Severity = severity(f.CVSS31, f.CVSS40, by31)
	if r.Owasp != nil {
		f.OWASP = new(owaspCategory(*r.Owasp))
	}
	return f
}
