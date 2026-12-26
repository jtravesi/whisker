package vulns

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/scope"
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
	// Target is set for the tools that scan one.
	Target *Target
}

// Target is what decides which vulnerabilities of a target a scan fixes
// (F-007).
type Target struct {
	ID uuid.UUID
	// TestUser is who the scan signed in as, or nil if it did not (F-008).
	TestUser *uuid.UUID
	// Rules that ran until the end.
	Rules []string
	// Answered are the pages (scope.Location.PageID) that could be seen, of
	// those with vulnerabilities that the scan could fix.
	Answered []string
	// Partial: the job did not see all that it should have, so it fixes
	// nothing.
	Partial bool
}

// Changes counts what a job changed.
type Changes struct {
	Found, Reopened, Fixed int64
	// Unadjusted are the adjusted scores that ended (F-013).
	Unadjusted int64
}

// Group updates the project's vulnerabilities with a job that finished
// well, or that ran out of time but keeps its findings. A job of a target only
// changes those of its target, and one of the code only those of the code. It
// runs in the transaction that stored the job's findings. Jobs of the same tool
// and project come in scan order; only a scan left unfinished by 0.1, which ran
// them in parallel, may come late. A late job adds its findings and changes
// nothing else.
func Group(ctx context.Context, q *sqlc.Queries, job Job, now time.Time) (Changes, error) {
	var c Changes
	var target *uuid.UUID
	if job.Target != nil {
		target = &job.Target.ID
	}
	late, err := q.NewerScanDone(ctx, sqlc.NewerScanDoneParams{ProjectID: job.ProjectID, ScanID: job.ScanID, Tool: job.Tool, TargetID: target})
	if err != nil {
		return Changes{}, fmt.Errorf("look for newer scans: %w", err)
	}
	if late {
		c.Found, err = q.UpsertVulnerabilities(ctx, sqlc.UpsertVulnerabilitiesParams{
			ScanJobID: job.ID, TargetID: target, RootDir: job.RootDir, FingerprintVersion: FingerprintVersion, Now: now,
		})
		if err != nil {
			return Changes{}, fmt.Errorf("store vulnerabilities: %w", err)
		}
		return c, found(ctx, q, job, false)
	}
	if err := q.LockToolVulnerabilities(ctx, sqlc.LockToolVulnerabilitiesParams{ProjectID: job.ProjectID, Tool: job.Tool, TargetID: target}); err != nil {
		return Changes{}, fmt.Errorf("lock vulnerabilities: %w", err)
	}
	c.Reopened, err = q.ReopenVulnerabilities(ctx, sqlc.ReopenVulnerabilitiesParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, ScanJobID: job.ID, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("reopen vulnerabilities: %w", err)
	}
	c.Found, err = q.UpsertVulnerabilities(ctx, sqlc.UpsertVulnerabilitiesParams{
		ScanJobID: job.ID, TargetID: target, RootDir: job.RootDir, FingerprintVersion: FingerprintVersion, Newest: true, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("store vulnerabilities: %w", err)
	}
	if err := found(ctx, q, job, true); err != nil {
		return Changes{}, err
	}
	c.Unadjusted, err = q.EndScoreAdjustments(ctx, sqlc.EndScoreAdjustmentsParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, ScanJobID: job.ID, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("end score adjustments: %w", err)
	}
	gone, err := fixable(ctx, q, job)
	if err != nil {
		return Changes{}, fmt.Errorf("list missing vulnerabilities: %w", err)
	}
	if len(gone) == 0 {
		return c, nil
	}
	if job.Target != nil {
		// Only the ones that no other access finds are fixed.
		if err := q.LoseVulnerabilityAccess(ctx, sqlc.LoseVulnerabilityAccessParams{Ids: gone, TestUserID: job.Target.TestUser}); err != nil {
			return Changes{}, fmt.Errorf("record what an access no longer finds: %w", err)
		}
	}
	c.Fixed, err = q.FixVulnerabilities(ctx, sqlc.FixVulnerabilitiesParams{
		ProjectID: job.ProjectID, ScanID: job.ScanID, Ids: gone, Now: now,
	})
	if err != nil {
		return Changes{}, fmt.Errorf("fix vulnerabilities: %w", err)
	}
	return c, nil
}

// found records the mode of the scan that found the job's vulnerabilities and,
// of those of a target, who did.
func found(ctx context.Context, q *sqlc.Queries, job Job, newest bool) error {
	if err := q.AddVulnerabilityModes(ctx, job.ID); err != nil {
		return fmt.Errorf("record the mode that found the vulnerabilities: %w", err)
	}
	if job.Target == nil {
		return nil
	}
	err := q.UpsertVulnerabilityAccess(ctx, sqlc.UpsertVulnerabilityAccessParams{ScanJobID: job.ID, TestUserID: job.Target.TestUser, Newest: newest})
	if err != nil {
		return fmt.Errorf("record who found the vulnerabilities: %w", err)
	}
	return nil
}

// fixable returns the vulnerabilities that the job proves to be gone, for its
// access if it is of a target.
func fixable(ctx context.Context, q *sqlc.Queries, job Job) ([]uuid.UUID, error) {
	if job.Target != nil {
		return fixableInTarget(ctx, q, job)
	}
	missing, err := q.ListMissingVulnerabilities(ctx, sqlc.ListMissingVulnerabilitiesParams{
		ProjectID: job.ProjectID, Tool: job.Tool, ScanID: job.ScanID,
	})
	if err != nil {
		return nil, err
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
	return fixed, nil
}

// fixableInTarget: not finding something in a target only proves that it is
// gone if its rule ran until the end and one of its pages answered.
func fixableInTarget(ctx context.Context, q *sqlc.Queries, job Job) ([]uuid.UUID, error) {
	t := job.Target
	if t.Partial || len(t.Rules) == 0 || len(t.Answered) == 0 {
		return nil, nil
	}
	missing, err := q.ListMissingTargetVulnerabilities(ctx, sqlc.ListMissingTargetVulnerabilitiesParams{
		ProjectID: job.ProjectID, Tool: job.Tool, TargetID: t.ID, TestUserID: t.TestUser, ScanID: job.ScanID,
	})
	if err != nil {
		return nil, err
	}
	answered := make(map[string]bool, len(t.Answered))
	for _, p := range t.Answered {
		answered[p] = true
	}
	var fixed []uuid.UUID
	for _, v := range missing {
		if slices.Contains(t.Rules, v.RuleID) && slices.ContainsFunc(v.Urls, func(u string) bool {
			l, ok := scope.Locate(u)
			return ok && answered[l.PageID()]
		}) {
			fixed = append(fixed, v.ID)
		}
	}
	return fixed, nil
}
