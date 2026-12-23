// Package triage changes what people decide about a vulnerability (F-012):
// its status, comments and report texts. A change, its history entry and its audit
// entries are saved together. internal/findings reads them.
package triage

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

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

var (
	// ErrInvalid: an unknown status or text, a comment or text that is not
	// text or is too long, or nothing to save.
	ErrInvalid = errors.New("invalid triage")
	// ErrStatusChanged: the status is not the one the user saw.
	ErrStatusChanged = errors.New("the status has changed")
)

// MaxComment is the longest comment, in characters.
const MaxComment = 2000

// Service implements triage.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService returns the triage service.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now}
}

// Change is what a user saves in the triage panel.
type Change struct {
	// Seen is the status the user saw when deciding.
	Seen string
	// Status may be the same as Seen: then there must be a comment.
	Status  string
	Comment string
}

// Save applies the change. p needs to be an analyst of the project, which
// must not be archived.
func (s *Service) Save(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c Change, meta auth.RequestMeta) error {
	c.Comment = strings.TrimSpace(c.Comment)
	if !slices.Contains(findings.Statuses, c.Status) || !utf8.ValidString(c.Comment) || strings.ContainsRune(c.Comment, 0) ||
		utf8.RuneCountInString(c.Comment) > MaxComment || (c.Status == c.Seen && c.Comment == "") {
		return ErrInvalid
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
		status, err := q.LockVulnerabilityStatus(ctx, sqlc.LockVulnerabilityStatusParams{ProjectID: projectID, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return findings.ErrNotFound
		}
		if err != nil {
			return err
		}
		if status != c.Seen {
			return ErrStatusChanged
		}
		event := sqlc.InsertUserVulnerabilityEventParams{VulnerabilityID: id, Kind: "comment", UserID: p.UserID, Now: now}
		// The comment itself is never audited (SEC-61).
		if c.Comment != "" {
			event.Comment = &c.Comment
			if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, audit.ActionVulnerabilityCommented, meta, map[string]any{
				"vulnerability_id": id,
			})); err != nil {
				return err
			}
		}
		if c.Status != status {
			event.Kind, event.FromStatus, event.ToStatus = "status", &status, &c.Status
			if err := q.SetVulnerabilityStatus(ctx, sqlc.SetVulnerabilityStatusParams{ProjectID: projectID, ID: id, Status: c.Status, Now: now}); err != nil {
				return err
			}
			if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, audit.ActionVulnerabilityStatusChanged, meta, map[string]any{
				"vulnerability_id": id, "from": status, "to": c.Status,
			})); err != nil {
				return err
			}
		}
		return q.InsertUserVulnerabilityEvent(ctx, event)
	})
}
