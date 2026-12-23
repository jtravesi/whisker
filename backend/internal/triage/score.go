package triage

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scoring"
)

var (
	// ErrSameVector: the vector is the original one, or the one it has.
	ErrSameVector = errors.New("the vector changes nothing")
	// ErrVectorChanged: the vector is not the one the user saw.
	ErrVectorChanged = errors.New("the vector has changed")
	// ErrVersionChanged: the project no longer shows that CVSS version.
	ErrVersionChanged = errors.New("the project shows another CVSS version")
)

// MaxJustification is the longest justification, in characters.
const MaxJustification = 2000

// ScoreChange is what a user saves in the CVSS editor (F-013).
type ScoreChange struct {
	// Version is the CVSS version the project shows, "3.1" or "4.0".
	Version string
	// Seen is the vector the user saw when deciding.
	Seen string
	// Vector is the new one; nil restores the original.
	Vector *string
	// Justification is needed to adjust, and refused when restoring.
	Justification string
}

// SaveScore adjusts the CVSS vector of a vulnerability in the version its
// project shows, or restores the original. The score is always calculated
// here. p needs to be an analyst of the project, which must not be archived.
func (s *Service) SaveScore(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c ScoreChange, meta auth.RequestMeta) error {
	next, err := cleanScore(&c)
	if err != nil {
		return err
	}
	now := s.now()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		if a.Archived {
			return projects.ErrArchived
		}
		_, err = q.LockVulnerabilityStatus(ctx, sqlc.LockVulnerabilityStatusParams{ProjectID: projectID, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return findings.ErrNotFound
		}
		if err != nil {
			return err
		}
		version, current, err := findings.ReadScore(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		if version != c.Version {
			return ErrVersionChanged
		}
		if current.Vector != c.Seen {
			return ErrVectorChanged
		}
		original := current
		if current.Adjusted != nil {
			original = current.Adjusted.Original
		}
		event := sqlc.InsertScoreEventParams{
			VulnerabilityID: id, UserID: p.UserID, CvssVersion: version, FromVector: current.Vector, FromScore: current.Score, Now: now,
		}
		var action audit.Action
		if next == nil {
			if current.Adjusted == nil {
				return nil
			}
			event.Kind, action = findings.HistoryScoreRestored, audit.ActionVulnerabilityScoreRestored
			event.ToVector, event.ToScore = original.Vector, original.Score
			err = q.DeleteVulnerabilityScore(ctx, sqlc.DeleteVulnerabilityScoreParams{VulnerabilityID: id, Version: version})
		} else {
			if next.Vector == original.Vector || next.Vector == current.Vector {
				return ErrSameVector
			}
			event.Kind, action = findings.HistoryScoreAdjusted, audit.ActionVulnerabilityScoreAdjusted
			event.ToVector, event.ToScore, event.Justification = next.Vector, next.Score, &c.Justification
			err = q.UpsertVulnerabilityScore(ctx, sqlc.UpsertVulnerabilityScoreParams{
				VulnerabilityID: id, Version: version, Vector: next.Vector, Score: next.Score, UserID: p.UserID, Now: now,
			})
		}
		if err != nil {
			return err
		}
		if err := q.InsertScoreEvent(ctx, event); err != nil {
			return err
		}
		// The justification is never audited (SEC-61).
		if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, action, meta, map[string]any{
			"vulnerability_id": id, "cvss_version": version, "from": event.FromScore, "to": event.ToScore,
		})); err != nil {
			return err
		}
		return q.TouchVulnerability(ctx, sqlc.TouchVulnerabilityParams{ProjectID: projectID, ID: id, Now: now})
	})
}

// cleanScore trims the justification and returns the new score, or nil to
// restore the original.
func cleanScore(c *ScoreChange) (*scoring.Score, error) {
	c.Justification = strings.TrimSpace(c.Justification)
	if c.Vector == nil {
		if c.Justification != "" {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	if n := utf8.RuneCountInString(c.Justification); n == 0 || n > MaxJustification ||
		!utf8.ValidString(c.Justification) || strings.ContainsRune(c.Justification, 0) {
		return nil, ErrInvalid
	}
	version, score, err := scoring.Base(*c.Vector)
	if err != nil || version != c.Version {
		return nil, ErrInvalid
	}
	return &score, nil
}
