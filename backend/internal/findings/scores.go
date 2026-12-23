package findings

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// ReadScore returns the CVSS version the project displays and the score of a
// vulnerability in it. The caller has checked who can read it.
func ReadScore(ctx context.Context, q *sqlc.Queries, projectID, id uuid.UUID) (string, Score, error) {
	version, err := q.GetProjectCVSSVersion(ctx, projectID)
	if err != nil {
		return "", Score{}, err
	}
	by31 := version == cvss31
	r, err := q.GetVulnerability(ctx, sqlc.GetVulnerabilityParams{ProjectID: projectID, ID: id, ByCvss31: by31})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", Score{}, ErrNotFound
	}
	if err != nil {
		return "", Score{}, err
	}
	v := Vulnerability{ID: id, Project: Project{ID: projectID, CVSSVersion: version}, Lead: fromRow(r.Finding, by31)}
	if err := addScores(ctx, q, []uuid.UUID{id}, map[uuid.UUID]*Vulnerability{id: &v}); err != nil {
		return "", Score{}, err
	}
	if by31 {
		return version, v.CVSS31, nil
	}
	return version, v.CVSS40, nil
}

// originals are the scores of one finding.
func originals(vector31 string, score31 float64, estimated31 bool, vector40 string, score40 float64, estimated40 bool) (v31, v40 Score) {
	none := estimated31 && estimated40
	return Score{Vector: vector31, Score: score31, Estimated: estimated31, FromSeverity: none},
		Score{Vector: vector40, Score: score40, Estimated: estimated40, FromSeverity: none}
}

// addScores fills the scores and the severity of vulnerabilities that have
// their lead and the CVSS version of their project.
func addScores(ctx context.Context, q *sqlc.Queries, ids []uuid.UUID, byID map[uuid.UUID]*Vulnerability) error {
	for _, v := range byID {
		v.CVSS31, v.CVSS40 = v.Lead.CVSS31, v.Lead.CVSS40
	}
	rows, err := q.ListVulnerabilityScores(ctx, ids)
	if err != nil {
		return err
	}
	for _, r := range rows {
		v := byID[r.VulnerabilityID]
		v31, v40 := originals(r.Cvss31Vector, r.Cvss31Score, r.Cvss31Estimated, r.Cvss40Vector, r.Cvss40Score, r.Cvss40Estimated)
		s, original := &v.CVSS40, v40
		if r.Version == cvss31 {
			s, original = &v.CVSS31, v31
		}
		*s = Score{Vector: r.Vector, Score: r.Score, Adjusted: &Adjustment{
			Original: original, By: User{ID: r.UserID, Username: r.Username, DisplayName: r.DisplayName}, At: r.UpdatedAt,
		}}
	}
	for _, v := range byID {
		v.Severity = severity(v.CVSS31, v.CVSS40, v.Project.CVSSVersion == cvss31)
	}
	return nil
}
