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
	ActionPasswordChanged       Action = "password_changed"
	ActionPasswordReset         Action = "password_reset"
	ActionMFAEnrolled           Action = "mfa_enrolled"
	ActionMFADisabled           Action = "mfa_disabled"
	ActionMFAReset              Action = "mfa_reset"
	ActionUserUpdated           Action = "user_updated"
	ActionRoleChanged           Action = "role_changed"
	ActionUserDisabled          Action = "user_disabled"
	ActionUserEnabled           Action = "user_enabled"
	ActionAccountUnlocked       Action = "account_unlocked"

	// Projects (docs/specs.md, F-002).
	ActionProjectCreated    Action = "project_created"
	ActionProjectUpdated    Action = "project_updated"
	ActionProjectArchived   Action = "project_archived"
	ActionProjectRestored   Action = "project_restored"
	ActionProjectDeleted    Action = "project_deleted"
	ActionMemberAdded       Action = "member_added"
	ActionMemberRoleChanged Action = "member_role_changed"
	ActionMemberRemoved     Action = "member_removed"

	// Targets (docs/specs.md, F-002).
	ActionTargetAdded              Action = "target_added"
	ActionTargetUpdated            Action = "target_updated"
	ActionTargetDeleted            Action = "target_deleted"
	ActionTargetAuthorised         Action = "target_authorised"
	ActionTargetAuthorisationEnded Action = "target_authorisation_ended"

	// Test users of targets (docs/specs.md, F-008).
	ActionTestUserAdded   Action = "test_user_added"
	ActionTestUserUpdated Action = "test_user_updated"
	ActionTestUserDeleted Action = "test_user_deleted"
	// Login tests of test users.
	ActionLoginTestStarted  Action = "login_test_started"
	ActionLoginTestFinished Action = "login_test_finished"

	// Private addresses of targets (docs/specs.md, F-002).
	ActionPrivateAddressRequested Action = "private_address_requested"
	ActionPrivateAddressApproved  Action = "private_address_approved"
	ActionPrivateAddressRefused   Action = "private_address_refused"
	ActionPrivateAddressRevoked   Action = "private_address_revoked"

	// Code uploads (docs/specs.md, F-003).
	ActionCodeUploaded   Action = "code_uploaded"
	ActionUploadRejected Action = "upload_rejected"
	ActionCodeDeleted    Action = "code_deleted"

	// Scans (docs/specs.md, F-004).
	ActionScanLaunched  Action = "scan_launched"
	ActionScanCancelled Action = "scan_cancelled"

	// Triage (docs/specs.md, F-012).
	ActionVulnerabilityStatusChanged Action = "vulnerability_status_changed"
	ActionVulnerabilityCommented     Action = "vulnerability_commented"
	ActionVulnerabilityTextsEdited   Action = "vulnerability_texts_edited"
	ActionVulnerabilityTextsRestored Action = "vulnerability_texts_restored"
	ActionVulnerabilityScoreAdjusted Action = "vulnerability_score_adjusted"
	ActionVulnerabilityScoreRestored Action = "vulnerability_score_restored"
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
	Actor  *uuid.UUID
	Action Action
	Target *uuid.UUID
	// Project is the project the event is about. It is not a foreign key,
	// so entries about a deleted project stay (F-002).
	Project   *uuid.UUID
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
		ProjectID:    e.Project,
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

// Filter selects audit events; zero values mean "no filter".
type Filter struct {
	Action   string
	UserID   *uuid.UUID
	From, To *time.Time
	BeforeID int64
	Limit    int
}

// Reader reads the audit log for admins.
type Reader struct {
	q *sqlc.Queries
}

// NewReader returns a reader on q.
func NewReader(q *sqlc.Queries) *Reader { return &Reader{q: q} }

// Search returns matching events, newest first, at most f.Limit (1-100).
func (r *Reader) Search(ctx context.Context, f Filter) ([]sqlc.SearchAuditEventsRow, error) {
	limit := f.Limit
	if limit < 1 || limit > 100 {
		limit = 50
	}
	p := sqlc.SearchAuditEventsParams{
		UserID: f.UserID, FromAt: f.From, ToAt: f.To, MaxRows: int32(limit), //nolint:gosec // G115: bounded above
	}
	if f.Action != "" {
		p.Action = &f.Action
	}
	if f.BeforeID > 0 {
		p.BeforeID = &f.BeforeID
	}
	return r.q.SearchAuditEvents(ctx, p)
}

// Count returns how many events match f, across all pages (f.BeforeID and
// f.Limit are ignored).
func (r *Reader) Count(ctx context.Context, f Filter) (int64, error) {
	p := sqlc.CountAuditEventsParams{UserID: f.UserID, FromAt: f.From, ToAt: f.To}
	if f.Action != "" {
		p.Action = &f.Action
	}
	return r.q.CountAuditEvents(ctx, p)
}
