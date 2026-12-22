// Package findings serves the findings that scan tool jobs stored (F-004,
// F-013 partial): a scan's findings, most severe first, and one finding.
// Every read checks the caller's role in the project (SEC-30, SEC-31).
package findings

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

var (
	// ErrNotFound: no such finding in this project.
	ErrNotFound = errors.New("finding not found")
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
	return v == "3.1", nil
}

// ListForScan returns a page of a scan's findings, most severe first in
// the CVSS version the project displays, and how many there are.
func (s *Service) ListForScan(ctx context.Context, p auth.Principal, projectID, scanID uuid.UUID, limit, offset int32) ([]Finding, int64, error) {
	var out []Finding
	var total int64
	// One snapshot: the page and the total agree.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		by31, err := viewer(ctx, q, p, projectID)
		if err != nil {
			return err
		}
		ok, err := q.ScanInProject(ctx, sqlc.ScanInProjectParams{ProjectID: projectID, ID: scanID})
		if err != nil {
			return err
		}
		if !ok {
			return ErrScanNotFound
		}
		rows, err := q.ListScanFindings(ctx, sqlc.ListScanFindingsParams{
			ProjectID: projectID, ScanID: scanID, ByCvss31: by31, Lim: limit, Off: offset,
		})
		if err != nil {
			return err
		}
		total, err = q.CountScanFindings(ctx, sqlc.CountScanFindingsParams{ProjectID: projectID, ScanID: scanID})
		if err != nil {
			return err
		}
		out = make([]Finding, len(rows))
		for i, r := range rows {
			out[i] = fromRow(r, by31)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// Get returns one finding of the project.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (Finding, error) {
	q := sqlc.New(s.pool)
	by31, err := viewer(ctx, q, p, projectID)
	if err != nil {
		return Finding{}, err
	}
	r, err := q.GetFinding(ctx, sqlc.GetFindingParams{ProjectID: projectID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return Finding{}, ErrNotFound
	}
	if err != nil {
		return Finding{}, err
	}
	return fromRow(r, by31), nil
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
	if by31 {
		f.Severity = Rating(f.CVSS31.Score)
	} else {
		f.Severity = Rating(f.CVSS40.Score)
	}
	if r.Owasp != nil {
		o := OWASP{ID: *r.Owasp}
		if c, ok := taxonomy.OWASP2025().Category(*r.Owasp); ok {
			o.Name = c.Name
		}
		f.OWASP = &o
	}
	return f
}
