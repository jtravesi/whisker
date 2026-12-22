package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/jtravesi/whisker/backend/internal/vulns"
)

// groupFindings is migration 11 (F-011): it groups the findings stored by
// 0.1 into vulnerabilities, scan by scan. It has its own copy of the SQL,
// which must stay as it is: the queries in internal/db/queries follow the
// newest schema, and this one runs on version 10.
//
// The top-level folder of those archives was not recorded, so it stays in
// the paths. Nor were the files a tool skipped or failed on: a job with any
// fixes nothing, and the next scan settles it.
func groupFindings() *goose.Migration {
	return goose.NewGoMigration(11, &goose.GoFunc{RunTx: groupFindingsUp}, &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{`DELETE FROM vulnerability_events`, `DELETE FROM vulnerabilities`} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		return nil
	}})
}

type groupedJob struct {
	id, scanID, projectID, tool string
	finishedAt                  time.Time
	// incomplete: the tool skipped or failed on some file.
	incomplete bool
}

func groupFindingsUp(ctx context.Context, tx *sql.Tx) error {
	jobs, err := finishedJobs(ctx, tx)
	if err != nil {
		return fmt.Errorf("list scan jobs: %w", err)
	}
	for _, j := range jobs {
		if err := groupJob(ctx, tx, j); err != nil {
			return fmt.Errorf("group the findings of job %s: %w", j.id, err)
		}
	}
	return nil
}

// finishedJobs lists the jobs that finished well, in scan order.
func finishedJobs(ctx context.Context, tx *sql.Tx) ([]groupedJob, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT j.id::text, j.scan_id::text, s.project_id::text, j.tool, j.finished_at, COALESCE(j.files_errored, 0) + COALESCE(j.files_skipped, 0) > 0
		FROM scan_jobs j JOIN scans s ON s.id = j.scan_id
		WHERE j.status = 'done'
		ORDER BY s.project_id, s.number, j.tool`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var jobs []groupedJob
	for rows.Next() {
		var j groupedJob
		if err := rows.Scan(&j.id, &j.scanID, &j.projectID, &j.tool, &j.finishedAt, &j.incomplete); err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

// jobItems returns the ids of a job's findings and what their fingerprints
// are made of.
func jobItems(ctx context.Context, tx *sql.Tx, jobID string) ([]string, []vulns.Item, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, category, rule_id, file_path, COALESCE(start_line, 0), COALESCE(start_col, 0), COALESCE(snippet, ''),
			COALESCE(ecosystem, ''), COALESCE(package, ''), COALESCE(installed_version, ''), COALESCE(secret_type, '')
		FROM findings WHERE scan_job_id = $1::text::uuid ORDER BY id`, jobID)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	var items []vulns.Item
	for rows.Next() {
		var id string
		var it vulns.Item
		if err := rows.Scan(&id, &it.Category, &it.RuleID, &it.File, &it.Line, &it.Col, &it.Snippet,
			&it.Ecosystem, &it.Package, &it.InstalledVersion, &it.SecretType); err != nil {
			return nil, nil, err
		}
		// Only what the fingerprint uses is kept: a job may have 40 MB of
		// snippets, and the migrate container little memory.
		it.Snippet = strings.Clone(vulns.CodeKey(it.Snippet))
		ids, items = append(ids, id), append(items, it)
	}
	return ids, items, rows.Err()
}

func groupJob(ctx context.Context, tx *sql.Tx, j groupedJob) error {
	ids, items, err := jobItems(ctx, tx, j.id)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings f SET fingerprint = u.fingerprint
			FROM unnest($1::text[], $2::bytea[]) AS u (id, fingerprint)
			WHERE f.id = u.id::uuid`, ids, vulns.Fingerprints("", items)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		WITH reopened AS (
			UPDATE vulnerabilities v SET status = 'open', updated_at = $4
			WHERE v.project_id = $1::text::uuid AND v.status = 'fixed'
			  AND v.fingerprint IN (SELECT f.fingerprint FROM findings f WHERE f.scan_job_id = $3::text::uuid)
			RETURNING v.id
		)
		INSERT INTO vulnerability_events (vulnerability_id, scan_id, from_status, to_status, created_at)
		SELECT id, $2::text::uuid, 'fixed', 'open', $4 FROM reopened`, j.projectID, j.scanID, j.id, j.finishedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vulnerabilities (
			project_id, fingerprint, fingerprint_version, category, tool, file_path, status, first_scan_id, last_scan_id,
			cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, created_at, updated_at
		)
		SELECT f.project_id, f.fingerprint, 1, min(f.category), min(f.tool), min(f.file_path), 'open', f.scan_id, f.scan_id,
			max(f.cvss31_score), (array_agg(f.id ORDER BY f.cvss31_score DESC, f.rule_id, f.id))[1],
			max(f.cvss40_score), (array_agg(f.id ORDER BY f.cvss40_score DESC, f.rule_id, f.id))[1],
			$2, $2
		FROM findings f
		WHERE f.scan_job_id = $1::text::uuid
		GROUP BY f.project_id, f.scan_id, f.fingerprint
		ON CONFLICT (project_id, fingerprint) DO UPDATE SET
			last_scan_id = EXCLUDED.last_scan_id,
			cvss31_score = EXCLUDED.cvss31_score, cvss31_finding_id = EXCLUDED.cvss31_finding_id,
			cvss40_score = EXCLUDED.cvss40_score, cvss40_finding_id = EXCLUDED.cvss40_finding_id,
			updated_at = EXCLUDED.updated_at`, j.id, j.finishedAt); err != nil {
		return err
	}
	if j.incomplete {
		return nil
	}
	_, err = tx.ExecContext(ctx, `
		WITH fixed AS (
			UPDATE vulnerabilities v SET status = 'fixed', updated_at = $4
			WHERE v.project_id = $1::text::uuid AND v.tool = $3 AND v.status = 'open' AND v.last_scan_id <> $2::text::uuid
			RETURNING v.id
		)
		INSERT INTO vulnerability_events (vulnerability_id, scan_id, from_status, to_status, created_at)
		SELECT id, $2::text::uuid, 'open', 'fixed', $4 FROM fixed`, j.projectID, j.scanID, j.tool, j.finishedAt)
	return err
}
