package targets

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// LoginTests are those of a target, or only that of one test user.
type LoginTests struct {
	Target   uuid.UUID
	TestUser *uuid.UUID
	// OnlyActive are those that wait or run.
	OnlyActive bool
}

// Dropped is how many login tests there were, and how many of them waited or
// ran.
type Dropped struct{ Found, Cancelled int }

// DropLoginTests deletes login tests (F-008), with their pictures: what they
// tried changed, or somebody cancels them. The worker notices, and stops the
// one that runs. The caller has the project locked.
func DropLoginTests(ctx context.Context, q *sqlc.Queries, p auth.Principal, a projects.Access, which LoginTests, now time.Time, meta auth.RequestMeta) (Dropped, error) {
	rows, err := q.LockLoginTests(ctx, sqlc.LockLoginTestsParams{TargetID: which.Target, TestUserID: which.TestUser})
	if err != nil {
		return Dropped{}, err
	}
	out := Dropped{Found: len(rows)}
	for _, r := range rows {
		active := r.Status == "queued" || r.Status == "running"
		if which.OnlyActive && !active {
			continue
		}
		if err := q.DeleteLoginTest(ctx, r.ID); err != nil {
			return Dropped{}, err
		}
		if !active {
			continue
		}
		out.Cancelled++
		t := LoginTest{ID: r.ID, TargetID: which.Target, Target: r.TargetName, TestUserID: r.TestUserID, TestUser: r.TestUserName, Method: r.Method}
		if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, audit.ActionLoginTestFinished, meta, t.Details("cancelled"))); err != nil {
			return Dropped{}, err
		}
	}
	return out, nil
}

// LoginTest is what the audit log says about one.
type LoginTest struct {
	ID, TargetID, TestUserID uuid.UUID
	Target, TestUser, Method string
}

// Details are those of an audit event. result is empty when it starts.
func (t LoginTest) Details(result string) map[string]any {
	d := map[string]any{
		"login_test_id": t.ID.String(), "target_id": t.TargetID.String(), "target_name": t.Target,
		"test_user_id": t.TestUserID.String(), "test_user_name": t.TestUser, "method": t.Method,
	}
	if result != "" {
		d["result"] = result
	}
	return d
}
