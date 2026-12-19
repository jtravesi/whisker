// Package audit writes the append-only audit log (SEC-60).
//
// Entries never contain passwords, codes, tokens or the username typed for
// an account that does not exist. Callers pass the queries of their own
// transaction so the entry is committed together with the change.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// Action names an audited event.
type Action string

// Audited events (docs/specs.md, F-001).
const (
	ActionLogin                 Action = "login"
	ActionLogout                Action = "logout"
	ActionAccountLocked         Action = "account_locked"
	ActionUserCreated           Action = "user_created"
	ActionBootstrapAdminCreated Action = "bootstrap_admin_created"
)

// Failure reasons for ActionLogin. Visible only to admins (F-001).
const (
	ReasonUnknownUser = "unknown_user"
	ReasonBadPassword = "bad_password"
	ReasonBadCode     = "bad_code"
	ReasonLocked      = "locked"
	ReasonDisabled    = "disabled"
)

// Event is one audit log entry.
type Event struct {
	Actor     *uuid.UUID
	Action    Action
	Target    *uuid.UUID
	Success   bool
	Reason    string
	RequestID string
	ClientIP  *netip.Addr
	// Details holds non-secret context, e.g. {"via": "cli"} or role changes.
	Details map[string]any
}

// Record inserts the event using q (usually bound to a transaction).
func Record(ctx context.Context, q *sqlc.Queries, at time.Time, e Event) error {
	details := []byte("{}")
	if len(e.Details) > 0 {
		var err error
		if details, err = json.Marshal(e.Details); err != nil {
			return fmt.Errorf("encode audit details: %w", err)
		}
	}
	outcome := "failure"
	if e.Success {
		outcome = "success"
	}
	err := q.InsertAuditEvent(ctx, sqlc.InsertAuditEventParams{
		At:           at,
		ActorUserID:  e.Actor,
		Action:       string(e.Action),
		TargetUserID: e.Target,
		Outcome:      outcome,
		Reason:       optional(e.Reason),
		RequestID:    optional(e.RequestID),
		ClientIp:     e.ClientIP,
		Details:      details,
	})
	if err != nil {
		return fmt.Errorf("write audit event %s: %w", e.Action, err)
	}
	return nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
