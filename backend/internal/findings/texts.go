package findings

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// The texts of a vulnerability that reports show and people edit (F-012).
const (
	TextTitle        = "title"
	TextDescription  = "description"
	TextImpact       = "impact"
	TextRemediation  = "remediation"
	TextReproduction = "reproduction"
)

// TextFields has all of them, in the order of the page.
var TextFields = []string{TextTitle, TextDescription, TextImpact, TextRemediation, TextReproduction}

// Text is one of them, plain text (SEC-16).
type Text struct {
	// Text is what someone wrote or, by default, Original.
	Text string
	// Original is the tool's, empty for those that tools do not give.
	Original string
	// By and At say who edited it last, or are nil.
	By *User
	At *time.Time
}

// ReadTexts returns the texts of a vulnerability. The caller has checked who
// can read them.
func ReadTexts(ctx context.Context, q *sqlc.Queries, projectID, id uuid.UUID) (map[string]Text, error) {
	version, err := q.GetProjectCVSSVersion(ctx, projectID)
	if err != nil {
		return nil, err
	}
	r, err := q.GetVulnerability(ctx, sqlc.GetVulnerabilityParams{ProjectID: projectID, ID: id, ByCvss31: version == cvss31})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return editedTexts(ctx, q, id, r.Finding)
}

// editedTexts are those of a vulnerability with this lead.
func editedTexts(ctx context.Context, q *sqlc.Queries, id uuid.UUID, lead sqlc.Finding) (map[string]Text, error) {
	out := make(map[string]Text, len(TextFields))
	for _, f := range TextFields {
		out[f] = Text{}
	}
	out[TextTitle] = Text{Text: lead.Title, Original: lead.Title}
	out[TextDescription] = Text{Text: lead.Description, Original: lead.Description}
	rows, err := q.ListVulnerabilityTexts(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		t := out[r.Field]
		t.Text, t.At = r.Body, &r.UpdatedAt
		t.By = &User{ID: r.UserID, Username: r.Username, DisplayName: r.DisplayName}
		out[r.Field] = t
	}
	return out, nil
}

func orElse(edited *string, original string) string {
	if edited != nil {
		return *edited
	}
	return original
}
