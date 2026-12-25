// Package logintests signs in once as a test user, to see if it works before
// a scan does (F-008). The api asks for a test, and reads or cancels it; the
// worker runs them one at a time, in a sandboxed container (SEC-10) whose
// only way out is the scope-gateway.
//
// The last test of each test user is kept. A change to what it tried deletes
// it (targets.DropLoginTests).
package logintests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/targets"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// TimeLimit of a test, since it starts to run.
const TimeLimit = 3 * time.Minute

var (
	// ErrNotTested: there is no test, or no picture of it.
	ErrNotTested = errors.New("no login test")
	// ErrActive: the test user has a test that waits or runs.
	ErrActive = errors.New("login test already waits or runs")
	// ErrFinished: there is nothing to cancel.
	ErrFinished = errors.New("login test already finished")
	// ErrOutdated: the target changed, so the credentials would go somewhere
	// else (SEC-44).
	ErrOutdated = errors.New("the test user does not match its target")
	// ErrUnreadable: the credentials were encrypted with another key.
	ErrUnreadable = errors.New("credentials encrypted with another key")
	// ErrExpired: the client certificate is no longer valid.
	ErrExpired = errors.New("client certificate expired")
)

// Status of a login test.
type Status string

// Statuses. The last three are those of the engine.
const (
	Queued       Status = "queued"
	Running      Status = "running"
	Passed       Status = Status(engine.Passed)
	NotConfirmed Status = Status(engine.NotConfirmed)
	Failed       Status = Status(engine.Failed)
)

// Reasons that are not the engine's.
const (
	// ReasonAddress: a host has a private address that nobody approved.
	ReasonAddress engine.Reason = "address_not_approved"
	// ReasonTool: whisker could not run the test, or stopped in the middle.
	ReasonTool engine.Reason = "tool_error"
)

// Step is one of the method, and how it goes.
type Step struct {
	Step engine.Step `json:"step"`
	// State is one of the engine's, or one of these.
	State engine.State `json:"state"`
	// Millis is how long it took, once it is known.
	Millis int64 `json:"millis,omitempty"`
}

// States of a step that the engine does not write.
const (
	Pending          engine.State = "pending"
	StepFailed       engine.State = "failed"
	StepNotConfirmed engine.State = "not_confirmed"
)

// Outcome is how a test ended. Its Picture is always empty: it is apart.
type Outcome struct {
	engine.Result
	// Needed are the requests that a passive scan has to allow.
	Needed []gateway.Request `json:"needed,omitempty"`
}

// Test is a login test.
type Test struct {
	ID        uuid.UUID
	Status    Status
	StartedBy string
	CreatedAt time.Time
	// StartedAt is nil while it waits, and FinishedAt and Outcome until it
	// ends.
	StartedAt, FinishedAt *time.Time
	Outcome               *Outcome
	Steps                 []Step
	// Ahead is how many go before, while it waits.
	Ahead      int
	HasPicture bool
}

// Service is the part of the api.
type Service struct {
	pool *pgxpool.Pool
	box  *secrets.Box
	now  func() time.Time
}

// NewService returns the part of the api. box only checks that the
// credentials can be read.
func NewService(pool *pgxpool.Pool, box *secrets.Box) *Service {
	return &Service{pool: pool, box: box, now: time.Now}
}

// ready says why a test user cannot sign in, or nil.
func ready(t targets.Target, u testusers.TestUser, now time.Time) error {
	if err := t.SignInReady(); err != nil {
		return err
	}
	st, err := testusers.SignInTarget(t)
	if err != nil {
		return err
	}
	switch c := u.Settings.Certificate; {
	case u.Settings.Outdated(st):
		return ErrOutdated
	case !u.Readable:
		return ErrUnreadable
	case c != nil && !now.Before(c.NotAfter):
		return ErrExpired
	}
	return nil
}

// Start asks for a login test, which replaces the last one of the test user.
func (s *Service) Start(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID, meta auth.RequestMeta) (Test, error) {
	var out Test
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		if a.Archived {
			return projects.ErrArchived
		}
		t, err := targets.Load(ctx, q, projectID, targetID)
		if err != nil {
			return err
		}
		u, err := testusers.Load(ctx, q, s.box, targetID, testUserID)
		if err != nil {
			return err
		}
		if u.LastTest != nil {
			// It may end meanwhile, but nobody else can ask for another.
			if st := Status(u.LastTest.Status); st == Queued || st == Running {
				return ErrActive
			}
		}
		now := s.now()
		if err := ready(t, u, now); err != nil {
			return err
		}
		if _, err := targets.DropLoginTests(ctx, q, p, a, targets.LoginTests{Target: targetID, TestUser: &testUserID}, now, meta); err != nil {
			return err
		}
		steps := []Step{}
		for _, st := range engine.Steps(u.Method, u.Settings) {
			steps = append(steps, Step{Step: st, State: Pending})
		}
		b, err := json.Marshal(steps)
		if err != nil {
			return err
		}
		id := uuid.New()
		if err := q.CreateLoginTest(ctx, sqlc.CreateLoginTestParams{TestUserID: testUserID, ID: id, StartedBy: p.UserID, Now: now, Steps: b}); err != nil {
			return err
		}
		if out, err = get(ctx, q, testUserID); err != nil {
			return err
		}
		l := targets.LoginTest{ID: id, TargetID: targetID, Target: t.Name, TestUserID: u.ID, TestUser: u.Name, Method: string(u.Method)}
		return audit.Record(ctx, q, now, projects.AuditEvent(p, a, audit.ActionLoginTestStarted, meta, l.Details("")))
	})
	if err != nil {
		return Test{}, err
	}
	return out, nil
}

// read runs fn on one snapshot, after checking that p may see the login tests
// of the project and that the test user is one of its own.
func (s *Service) read(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.CheckAccess(ctx, q, p, projectID)
		if err != nil {
			return err
		}
		if !a.Allows(projects.RoleAnalyst) {
			return projects.ErrForbidden
		}
		if err := owned(ctx, q, projectID, targetID, testUserID); err != nil {
			return err
		}
		return fn(q)
	})
}

// owned checks that the test user is one of the target, and the target one of
// the project.
func owned(ctx context.Context, q *sqlc.Queries, projectID, targetID, testUserID uuid.UUID) error {
	if _, err := targets.Load(ctx, q, projectID, targetID); err != nil {
		return err
	}
	rows, err := q.ListTestUsers(ctx, sqlc.ListTestUsersParams{TargetID: targetID, ID: &testUserID})
	if err == nil && len(rows) == 0 {
		err = testusers.ErrNotFound
	}
	return err
}

// Get returns the last login test of a test user.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID) (Test, error) {
	var out Test
	err := s.read(ctx, p, projectID, targetID, testUserID, func(q *sqlc.Queries) (err error) {
		out, err = get(ctx, q, testUserID)
		return err
	})
	return out, err
}

func get(ctx context.Context, q *sqlc.Queries, testUserID uuid.UUID) (Test, error) {
	r, err := q.GetLoginTest(ctx, testUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Test{}, ErrNotTested
	}
	if err != nil {
		return Test{}, err
	}
	l := r.LoginTest
	out := Test{
		ID: l.ID, Status: Status(l.Status), StartedBy: r.StartedByUsername, CreatedAt: l.CreatedAt, StartedAt: l.StartedAt, FinishedAt: l.FinishedAt,
		Ahead: int(r.Ahead), HasPicture: r.HasPicture,
	}
	if err := json.Unmarshal(l.Steps, &out.Steps); err != nil {
		return Test{}, fmt.Errorf("steps of a login test: %w", err)
	}
	if l.Result != nil {
		out.Outcome = &Outcome{}
		if err := json.Unmarshal(l.Result, out.Outcome); err != nil {
			return Test{}, fmt.Errorf("result of a login test: %w", err)
		}
	}
	return out, nil
}

// Picture returns the last page of a test that did not pass, as a PNG.
func (s *Service) Picture(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID) ([]byte, error) {
	var out []byte
	err := s.read(ctx, p, projectID, targetID, testUserID, func(q *sqlc.Queries) (err error) {
		out, err = q.GetLoginTestPicture(ctx, testUserID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotTested
		}
		return err
	})
	return out, err
}

// Cancel deletes a test that waits or runs: the worker stops it.
func (s *Service) Cancel(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID, meta auth.RequestMeta) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		if err := owned(ctx, q, projectID, targetID, testUserID); err != nil {
			return err
		}
		n, err := targets.DropLoginTests(ctx, q, p, a, targets.LoginTests{Target: targetID, TestUser: &testUserID, OnlyActive: true}, s.now(), meta)
		switch {
		case err != nil:
			return err
		case n.Found == 0:
			return ErrNotTested
		case n.Cancelled == 0:
			return ErrFinished
		}
		return nil
	})
}
