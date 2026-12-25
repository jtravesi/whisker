package findings

import (
	"context"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

// Dashboard has the counts of the vulnerabilities of some projects (F-011).
// Each one is the Total of the Page with the same Filter.
type Dashboard struct {
	// Projects counts the projects covered.
	Projects int64
	// HasFinishedScan: a scan of any of them is done, failed or cancelled.
	HasFinishedScan bool
	// Severities, OWASP, Modes and Tools count open and confirmed ones;
	// Statuses, all of them.
	Severities map[Severity]int64
	Statuses   map[string]int64
	// OWASP, Modes and Tools have only what has any, highest count first.
	OWASP []OWASPCount
	Modes []ModeCount
	Tools []ToolCount
}

// OWASPCount is how many vulnerabilities a category has.
type OWASPCount struct {
	OWASP
	Count int64
}

// ModeCount is how many vulnerabilities the scans of a mode found.
type ModeCount struct {
	Mode  string
	Count int64
}

// ToolCount is how many vulnerabilities a tool found.
type ToolCount struct {
	Tool  string
	Count int64
}

// Dashboard counts the vulnerabilities of the project, archived or not.
func (s *Service) Dashboard(ctx context.Context, p auth.Principal, projectID uuid.UUID) (Dashboard, error) {
	return s.dashboard(ctx, p, &projectID)
}

// DashboardAll counts those of every project p can see and is not archived.
func (s *Service) DashboardAll(ctx context.Context, p auth.Principal) (Dashboard, error) {
	return s.dashboard(ctx, p, nil)
}

func (s *Service) dashboard(ctx context.Context, p auth.Principal, projectID *uuid.UUID) (Dashboard, error) {
	out := Dashboard{Severities: map[Severity]int64{}, Statuses: map[string]int64{}}
	err := s.snapshot(ctx, func(q *sqlc.Queries) error {
		if projectID != nil {
			if _, err := viewer(ctx, q, p, *projectID); err != nil {
				return err
			}
		}
		scope, err := q.DashboardScope(ctx, sqlc.DashboardScopeParams{UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID})
		if err != nil {
			return err
		}
		out.Projects, out.HasFinishedScan = scope.Projects, scope.HasFinishedScan
		rows, err := q.DashboardCounts(ctx, sqlc.DashboardCountsParams{UserID: p.UserID, IsAdmin: p.IsAdmin(), ProjectID: projectID})
		if err != nil {
			return err
		}
		for _, r := range rows {
			switch r.Block {
			case "severity":
				out.Severities[Severity(r.Key)] = r.Total
			case "status":
				out.Statuses[r.Key] = r.Total
			case "mode":
				out.Modes = append(out.Modes, ModeCount{Mode: r.Key, Count: r.Total})
			case "tool":
				out.Tools = append(out.Tools, ToolCount{Tool: r.Key, Count: r.Total})
			case "owasp":
				out.OWASP = append(out.OWASP, OWASPCount{OWASP: owaspCategory(r.Key), Count: r.Total})
			}
		}
		return nil
	})
	if err != nil {
		return Dashboard{}, err
	}
	return out, nil
}

// owaspCategory names a category by its ID, e.g. "A05:2025".
func owaspCategory(id string) OWASP {
	o := OWASP{ID: id}
	if c, ok := taxonomy.OWASP2025().Category(id); ok {
		o.Name = c.Name
	}
	return o
}
