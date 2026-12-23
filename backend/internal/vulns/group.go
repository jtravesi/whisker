package vulns

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// Job is a finished tool job whose findings are already stored.
type Job struct {
	ID, ScanID, ProjectID uuid.UUID
	Tool                  string
	// RootDir is the archive's top-level folder, or empty.
	RootDir string
	// Unanalysed are the files, relative to the code root, that the tool
	// skipped or failed on: not finding something in them proves nothing.
	Unanalysed []string
}

// Changes counts what a job changed.
type Changes struct {
	Found, Reopened, Fixed int64
	// Unadjusted are the adjusted scores that ended (F-013).
	Unadjusted int64
}

// Group updates the project's vulnerabilities with a job that finished
// well. It runs in the transaction that stored the job's findings. Jobs of
// the same tool and project come in scan order; only a scan left unfinished
// by 0.1, which ran them in parallel, may come late. A late job adds its
// findings and changes nothing else.
func Group(ctx context.Context, q *sqlc.Queries, job Job, now time.Time) (Changes, error) {
	var c Changes
	late, err := q.NewerScanDone(ctx, sqlc.NewerScanDoneParams{ProjectID: job.ProjectID, ScanID: job.ScanID, Tool: job.Tool})
	if err != nil {
		return Changes{}, fmt.Errorf("look for newer scans: %w", err)
	}
	if late {
		c.Found, err = q.UpsertVulnerabilities(ctx, sqlc.UpsertVulnerabilitiesParams{
			ScanJobID: job.ID, RootDir: job.RootDir, FingerprintVersion: FingerprintVersion, Now: now,
		})
		if err != nil {
			return Changes{}, fmt.Errorf("store vulnerabilities: %w", err)
		}
		return c, nil
	}
	if err := q.LockToolVulnerabilities(ctx, sqlc.LockToolVulnerabilitiesParams{ProjectID: job.ProjectID, Tool: job.Tool}); err != nil {
		return Changes{}, fmt.Errorf("lock vulnerabilities: %w", err)
	}
	c.Reopened, err = q.ReopenVulnerabilities(ctx, sqlc.ReopenVulnerabilitiesParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, ScanJobID: job.ID, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("reopen vulnerabilities: %w", err)
	}
	c.Found, err = q.UpsertVulnerabilities(ctx, sqlc.UpsertVulnerabilitiesParams{
		ScanJobID: job.ID, RootDir: job.RootDir, FingerprintVersion: FingerprintVersion, Newest: true, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("store vulnerabilities: %w", err)
	}
	c.Unadjusted, err = q.EndScoreAdjustments(ctx, sqlc.EndScoreAdjustmentsParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, ScanJobID: job.ID, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("end score adjustments: %w", err)
	}
	missing, err := q.ListMissingVulnerabilities(ctx, sqlc.ListMissingVulnerabilitiesParams{
		ProjectID: job.ProjectID, Tool: job.Tool, ScanID: job.ScanID,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("list missing vulnerabilities: %w", err)
	}
	unanalysed := make(map[string]bool, len(job.Unanalysed))
	for _, f := range job.Unanalysed {
		// The path as it is too: vulnerabilities last found in an archive
		// whose top-level folder was not known keep it.
		unanalysed[f], unanalysed[TrimRoot(job.RootDir, f)] = true, true
	}
	var fixed []uuid.UUID
	for _, v := range missing {
		if !unanalysed[v.FilePath] {
			fixed = append(fixed, v.ID)
		}
	}
	if len(fixed) == 0 {
		return c, nil
	}
	c.Fixed, err = q.FixVulnerabilities(ctx, sqlc.FixVulnerabilitiesParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, Ids: fixed, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("fix vulnerabilities: %w", err)
	}
	return c, nil
}
