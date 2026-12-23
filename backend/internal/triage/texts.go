package triage

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// ErrTextsChanged: the texts are not those the user saw.
var ErrTextsChanged = errors.New("the texts have changed")

// Longest texts, in characters.
const (
	MaxTitle = 200
	MaxText  = 10000
)

// TextChange is what a user saves in the report texts.
type TextChange struct {
	// Version is that of the texts the user saw.
	Version int32
	// Texts has the new text of each field to change; nil restores the
	// tool's.
	Texts map[string]*string
}

// SaveTexts edits and restores report texts. A text that is the same as the
// tool's is not an edit: it restores it. p needs to be an analyst of the
// project, which must not be archived.
func (s *Service) SaveTexts(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, c TextChange, meta auth.RequestMeta) error {
	texts, err := cleanTexts(c.Texts)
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
		version, err := q.LockVulnerabilityTexts(ctx, sqlc.LockVulnerabilityTextsParams{ProjectID: projectID, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return findings.ErrNotFound
		}
		if err != nil {
			return err
		}
		if version != c.Version {
			return ErrTextsChanged
		}
		current, err := findings.ReadTexts(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		var edited, restored []string
		for _, field := range findings.TextFields {
			next, given := texts[field]
			if !given {
				continue
			}
			old := current[field]
			event := sqlc.InsertTextEventParams{VulnerabilityID: id, UserID: p.UserID, TextField: field, TextReplaced: old.Text, Now: now}
			switch {
			case next == nil || *next == strings.TrimSpace(old.Original):
				if old.By == nil {
					continue
				}
				event.Kind = findings.HistoryRestored
				restored = append(restored, field)
				err = q.DeleteVulnerabilityText(ctx, sqlc.DeleteVulnerabilityTextParams{VulnerabilityID: id, Field: field})
			case *next == old.Text:
				continue
			default:
				event.Kind = findings.HistoryEdited
				edited = append(edited, field)
				err = q.UpsertVulnerabilityText(ctx, sqlc.UpsertVulnerabilityTextParams{VulnerabilityID: id, Field: field, Body: *next, UserID: p.UserID, Now: now})
			}
			if err != nil {
				return err
			}
			if err := q.InsertTextEvent(ctx, event); err != nil {
				return err
			}
		}
		// The texts themselves are never audited (SEC-61).
		for _, e := range []struct {
			action audit.Action
			fields []string
		}{{audit.ActionVulnerabilityTextsEdited, edited}, {audit.ActionVulnerabilityTextsRestored, restored}} {
			if len(e.fields) == 0 {
				continue
			}
			if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, e.action, meta, map[string]any{
				"vulnerability_id": id, "texts": e.fields,
			})); err != nil {
				return err
			}
		}
		if len(edited)+len(restored) == 0 {
			return nil
		}
		return q.BumpTextsVersion(ctx, sqlc.BumpTextsVersionParams{ProjectID: projectID, ID: id, Now: now})
	})
}

// cleanTexts checks the fields and their texts, and returns them without
// surrounding space and with \n line ends.
func cleanTexts(in map[string]*string) (map[string]*string, error) {
	if len(in) == 0 {
		return nil, ErrInvalid
	}
	out := maps.Clone(in)
	for field, text := range in {
		if !slices.Contains(findings.TextFields, field) {
			return nil, ErrInvalid
		}
		if text == nil {
			continue
		}
		if !utf8.ValidString(*text) || strings.ContainsRune(*text, 0) {
			return nil, ErrInvalid
		}
		t := strings.TrimSpace(strings.ReplaceAll(*text, "\r\n", "\n"))
		n, most := utf8.RuneCountInString(t), MaxText
		if field == findings.TextTitle {
			most = MaxTitle
			if n == 0 || strings.ContainsFunc(t, func(r rune) bool {
				return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
			}) {
				return nil, ErrInvalid
			}
		}
		if n > most {
			return nil, ErrInvalid
		}
		out[field] = &t
	}
	return out, nil
}
