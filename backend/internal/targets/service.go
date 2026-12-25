package targets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Service implements targets.
type Service struct {
	pool     *pgxpool.Pool
	resolver Resolver
	now      func() time.Time
}

// NewService returns a targets service backed by pool, that looks up hosts
// with resolver.
func NewService(pool *pgxpool.Pool, resolver Resolver) *Service {
	return &Service{pool: pool, resolver: resolver, now: time.Now}
}

// read runs fn on one snapshot, so that a target, its hosts and its
// authorisation agree, after checking that p may see the project.
func (s *Service) read(ctx context.Context, p auth.Principal, projectID uuid.UUID, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.CheckAccess(ctx, q, p, projectID)
		if err != nil {
			return err
		}
		if !a.Allows(projects.RoleViewer) {
			return projects.ErrForbidden
		}
		return fn(q)
	})
}

// change runs fn with the project locked, after checking that it is active
// and p manages it. Targets are only written under that lock.
func (s *Service) change(ctx context.Context, p auth.Principal, projectID uuid.UUID, fn func(q *sqlc.Queries, a projects.Access) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleManager)
		if err != nil {
			return err
		}
		if a.Archived {
			return projects.ErrArchived
		}
		return fn(q, a)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "targets_project_id_name_key" {
		return ErrNameTaken
	}
	return err
}

// List returns the project's targets, sorted by name.
func (s *Service) List(ctx context.Context, p auth.Principal, projectID uuid.UUID) ([]Target, error) {
	var out []Target
	err := s.read(ctx, p, projectID, func(q *sqlc.Queries) (err error) {
		out, err = load(ctx, q, projectID, nil)
		return err
	})
	return out, err
}

// Get returns one target.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (Target, error) {
	var out Target
	err := s.read(ctx, p, projectID, func(q *sqlc.Queries) (err error) {
		out, err = get(ctx, q, projectID, id)
		return err
	})
	return out, err
}

// Authorisations returns the newest authorisations of a target, newest
// first.
func (s *Service) Authorisations(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) ([]Authorisation, error) {
	var out []Authorisation
	err := s.read(ctx, p, projectID, func(q *sqlc.Queries) error {
		if _, err := get(ctx, q, projectID, id); err != nil {
			return err
		}
		rows, err := q.ListTargetAuthorisations(ctx, sqlc.ListTargetAuthorisationsParams{ProjectID: projectID, TargetID: id, Lim: MaxAuthorisations})
		if err != nil {
			return err
		}
		out = make([]Authorisation, 0, len(rows))
		for _, r := range rows {
			a, err := authorisation(r.TargetAuthorisation, r.RecordedByUsername, r.EndedByUsername)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// Load reads a target of the project in the transaction of q. The caller has
// checked access to the project, and locked it if the target must not change.
func Load(ctx context.Context, q *sqlc.Queries, projectID, id uuid.UUID) (Target, error) {
	return get(ctx, q, projectID, id)
}

func get(ctx context.Context, q *sqlc.Queries, projectID, id uuid.UUID) (Target, error) {
	ts, err := load(ctx, q, projectID, &id)
	if err != nil {
		return Target{}, err
	}
	if len(ts) == 0 {
		return Target{}, ErrNotFound
	}
	return ts[0], nil
}

// load reads one target of the project, or all of them when id is nil.
func load(ctx context.Context, q *sqlc.Queries, projectID uuid.UUID, id *uuid.UUID) ([]Target, error) {
	rows, err := q.ListTargets(ctx, sqlc.ListTargetsParams{ProjectID: projectID, TargetID: id})
	if err != nil {
		return nil, err
	}
	out := make([]Target, len(rows))
	ids := make([]uuid.UUID, len(rows))
	byID := make(map[uuid.UUID]*Target, len(rows))
	for i, r := range rows {
		t := r.Target
		out[i] = Target{
			Input: Input{
				Name: t.Name, StartURL: t.StartUrl, MaxRequestsPerSec: int(t.MaxRequestsPerSecond), AcceptInvalidCerts: t.AcceptInvalidCertificates,
				Scope: scope.Scope{Hosts: []scope.Host{}, Allowed: t.AllowedPaths, Excluded: t.ExcludedPaths},
			},
			ID: t.ID, Version: t.Version, CreatedBy: User{ID: t.CreatedBy, Username: r.CreatedByUsername},
			CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
		}
		ids[i], byID[t.ID] = t.ID, &out[i]
	}
	if len(ids) == 0 {
		return out, nil
	}
	hosts, err := q.ListTargetHosts(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		t := byID[h.TargetID]
		host := scope.Host{Name: h.Host, Port: int(h.Port)}
		c := HostCheck{Status: HostPublic}
		switch {
		case h.CheckedAt == nil:
			c.Status = HostUnchecked
		case !h.Resolved:
			c.Status = HostUnresolved
		}
		if h.SignIn {
			t.Scope.SignIn, t.SignInChecks = append(t.Scope.SignIn, host), append(t.SignInChecks, c)
		} else {
			t.Scope.Hosts, t.Checks = append(t.Scope.Hosts, host), append(t.Checks, c)
		}
	}
	addrs, err := q.ListCurrentTargetAddresses(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		t := byID[a.TargetID]
		host := scope.Host{Name: a.Host, Port: int(a.Port)}
		var c *HostCheck
		if i := slices.Index(t.Scope.Hosts, host); i >= 0 {
			c = &t.Checks[i]
		} else {
			c = &t.SignInChecks[slices.Index(t.Scope.SignIn, host)]
		}
		if c.Status == HostUnresolved {
			continue // what it had before
		}
		c.Status = HostPrivate
		if st := Approval(a.Status); st.rank() > c.Approval.rank() {
			c.Approval, c.Reason = st, a.Reason
		}
	}
	auths, err := q.LatestTargetAuthorisations(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range auths {
		a, err := authorisation(r.TargetAuthorisation, r.RecordedByUsername, r.EndedByUsername)
		if err != nil {
			return nil, err
		}
		byID[r.TargetAuthorisation.TargetID].Authorisation = &a
	}
	last, err := q.LatestTargetScans(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range last {
		byID[r.TargetID].LastScan = &Scan{ID: r.ID, Number: r.Number, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

func authorisation(r sqlc.TargetAuthorisation, recordedBy string, endedBy *string) (Authorisation, error) {
	a := Authorisation{
		ID: r.ID, Reference: r.Reference, RecordedAt: r.RecordedAt,
		RecordedBy: User{ID: r.RecordedBy, Username: recordedBy},
	}
	if err := json.Unmarshal(r.Scope, &a.Scope); err != nil {
		return Authorisation{}, fmt.Errorf("authorised scope: %w", err)
	}
	if r.EndedAt != nil && r.EndedBy != nil && endedBy != nil {
		a.End = &End{By: User{ID: *r.EndedBy, Username: *endedBy}, At: *r.EndedAt}
		if err := json.Unmarshal(r.Widened, &a.End.Widened); err != nil {
			return Authorisation{}, fmt.Errorf("widened scope: %w", err)
		}
	}
	return a, nil
}

func event(p auth.Principal, a projects.Access, action audit.Action, meta auth.RequestMeta, id uuid.UUID, name string, details map[string]any) audit.Event {
	if details == nil {
		details = map[string]any{}
	}
	details["target_id"], details["target_name"] = id.String(), name
	return projects.AuditEvent(p, a, action, meta, details)
}

// check validates what a person wrote and looks up its hosts. It runs
// before the transaction, which would keep the project locked meanwhile.
func (s *Service) check(ctx context.Context, p auth.Principal, projectID uuid.UUID, in Input) (Input, map[string]lookup, error) {
	if err := s.mayManage(ctx, p, projectID); err != nil {
		return Input{}, nil, err
	}
	in, err := in.normalise()
	if err != nil {
		return Input{}, nil, err
	}
	found, err := s.lookUp(ctx, in.Scope)
	return in, found, err
}

// Add adds a target to an active project.
func (s *Service) Add(ctx context.Context, p auth.Principal, projectID uuid.UUID, in Input, meta auth.RequestMeta) (Target, error) {
	in, found, err := s.check(ctx, p, projectID, in)
	if err != nil {
		return Target{}, err
	}
	var out Target
	err = s.change(ctx, p, projectID, func(q *sqlc.Queries, a projects.Access) error {
		n, err := q.CountTargets(ctx, projectID)
		if err != nil {
			return err
		}
		if n >= MaxTargets {
			return ErrLimit
		}
		now := s.now()
		id, err := q.CreateTarget(ctx, sqlc.CreateTargetParams{
			ProjectID: projectID, Name: in.Name, StartUrl: in.StartURL, AllowedPaths: in.Scope.Allowed, ExcludedPaths: in.Scope.Excluded,
			MaxRequestsPerSecond:      int32(in.MaxRequestsPerSec), //nolint:gosec // G115: bounded by normalise
			AcceptInvalidCertificates: in.AcceptInvalidCerts, CreatedBy: p.UserID, Now: now,
		})
		if err != nil {
			return err
		}
		if err := audit.Record(ctx, q, now, event(p, a, audit.ActionTargetAdded, meta, id, in.Name, nil)); err != nil {
			return err
		}
		if err := putHosts(ctx, q, p, a, id, in, found, now, meta); err != nil {
			return err
		}
		out, err = get(ctx, q, projectID, id)
		return err
	})
	if err != nil {
		return Target{}, err
	}
	return out, nil
}

// changed names the fields that differ, as the API calls them.
func (in Input) changed(next Input) []string {
	out := []string{}
	for _, f := range []struct {
		name string
		same bool
	}{
		{"name", in.Name == next.Name},
		{"start_url", in.StartURL == next.StartURL},
		{"hosts", slices.Equal(in.Scope.Hosts, next.Scope.Hosts)},
		{"sign_in_hosts", slices.Equal(in.Scope.SignIn, next.Scope.SignIn)},
		{"allowed_paths", slices.Equal(in.Scope.Allowed, next.Scope.Allowed)},
		{"excluded_paths", slices.Equal(in.Scope.Excluded, next.Scope.Excluded)},
		{"max_requests_per_second", in.MaxRequestsPerSec == next.MaxRequestsPerSec},
		{"accept_invalid_certificates", in.AcceptInvalidCerts == next.AcceptInvalidCerts},
	} {
		if !f.same {
			out = append(out, f.name)
		}
	}
	return out
}

// Update edits a target the person saw in the given version. Widening the
// scope ends a valid authorisation: without endAuthorisation it is refused
// with a *WidenedError. Saving it without changes checks its hosts again.
func (s *Service) Update(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, version int32, in Input, endAuthorisation bool, meta auth.RequestMeta) (Target, error) {
	// Before anything is looked up: another project's target is not found.
	if _, err := s.Get(ctx, p, projectID, id); err != nil {
		return Target{}, err
	}
	in, found, err := s.check(ctx, p, projectID, in)
	if err != nil {
		return Target{}, err
	}
	var out Target
	err = s.change(ctx, p, projectID, func(q *sqlc.Queries, a projects.Access) error {
		cur, err := get(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		if cur.Version != version {
			return ErrChanged
		}
		now := s.now()
		fields := cur.changed(in)
		if len(fields) == 0 {
			if err := putHosts(ctx, q, p, a, id, in, found, now, meta); err != nil {
				return err
			}
			out, err = get(ctx, q, projectID, id)
			return err
		}
		widened := cur.Scope.Widened(in.Scope)
		ends := cur.Authorised() && len(widened) > 0
		if ends && !endAuthorisation {
			return &WidenedError{Changes: widened}
		}
		if err := q.UpdateTarget(ctx, sqlc.UpdateTargetParams{
			ProjectID: projectID, ID: id, Name: in.Name, StartUrl: in.StartURL, AllowedPaths: in.Scope.Allowed, ExcludedPaths: in.Scope.Excluded,
			MaxRequestsPerSecond:      int32(in.MaxRequestsPerSec), //nolint:gosec // G115: bounded by normalise
			AcceptInvalidCertificates: in.AcceptInvalidCerts, Now: now,
		}); err != nil {
			return err
		}
		// An allowed host that is now only for signing in keeps its approval,
		// which covered more. The other way round it does not: an admin said
		// yes to signing in, not to testing it.
		gone := slices.DeleteFunc(slices.Clone(cur.Scope.SignIn), func(h scope.Host) bool { return slices.Contains(in.Scope.SignIn, h) })
		for _, h := range cur.Scope.Hosts {
			if !slices.Contains(in.Scope.Hosts, h) && !slices.Contains(in.Scope.SignIn, h) {
				gone = append(gone, h)
			}
		}
		for _, h := range gone {
			if err := q.DeleteTargetHost(ctx, sqlc.DeleteTargetHostParams{TargetID: id, Host: h.Name, Port: int32(h.Port)}); err != nil { //nolint:gosec // G115: a stored port
				return err
			}
		}
		if err := audit.Record(ctx, q, now, event(p, a, audit.ActionTargetUpdated, meta, id, in.Name, map[string]any{"fields": fields})); err != nil {
			return err
		}
		if err := putHosts(ctx, q, p, a, id, in, found, now, meta); err != nil {
			return err
		}
		if ends {
			b, err := json.Marshal(widened)
			if err != nil {
				return err
			}
			if err := q.EndTargetAuthorisation(ctx, sqlc.EndTargetAuthorisationParams{ID: cur.Authorisation.ID, EndedBy: &p.UserID, Now: now, Widened: b}); err != nil {
				return err
			}
			if err := audit.Record(ctx, q, now, event(p, a, audit.ActionTargetAuthorisationEnded, meta, id, in.Name, map[string]any{
				"authorisation_id": cur.Authorisation.ID.String(),
			})); err != nil {
				return err
			}
		}
		// What a login test tried is not there any more. One that goes on ends
		// with the authorisation too.
		moved := slices.ContainsFunc(fields, func(f string) bool { return f == "start_url" || f == "hosts" || f == "sign_in_hosts" })
		if moved || ends {
			if _, err := DropLoginTests(ctx, q, p, a, LoginTests{Target: id, OnlyActive: !moved}, now, meta); err != nil {
				return err
			}
		}
		out, err = get(ctx, q, projectID, id)
		return err
	})
	if err != nil {
		return Target{}, err
	}
	return out, nil
}

// Delete deletes a target with its authorisations. Its scans and what they
// found stay.
func (s *Service) Delete(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) error {
	return s.change(ctx, p, projectID, func(q *sqlc.Queries, a projects.Access) error {
		t, err := get(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		used, err := q.TargetInUse(ctx, id)
		if err != nil {
			return err
		}
		if used {
			return ErrInUse
		}
		if _, err := DropLoginTests(ctx, q, p, a, LoginTests{Target: id}, s.now(), meta); err != nil {
			return err
		}
		if err := q.DeleteTarget(ctx, sqlc.DeleteTargetParams{ProjectID: projectID, ID: id}); err != nil {
			return err
		}
		return audit.Record(ctx, q, s.now(), event(p, a, audit.ActionTargetDeleted, meta, id, t.Name, nil))
	})
}

// Authorise records that p confirms that testing the target, with the scope
// of the version they saw, is authorised (SEC-03).
func (s *Service) Authorise(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, version int32, reference string, meta auth.RequestMeta) (Target, error) {
	var out Target
	err := s.change(ctx, p, projectID, func(q *sqlc.Queries, a projects.Access) error {
		cur, err := get(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		if cur.Version != version {
			return ErrChanged
		}
		reference := strings.TrimSpace(reference)
		var bad InvalidError
		if !printable(reference) {
			bad.add(FieldReference, ReasonInvalid)
		} else if utf8.RuneCountInString(reference) > MaxReferenceLength {
			bad.add(FieldReference, ReasonOutOfRange)
		}
		if len(bad.Fields) > 0 {
			return &bad
		}
		b, err := json.Marshal(cur.Scope)
		if err != nil {
			return err
		}
		now := s.now()
		if err := q.CreateTargetAuthorisation(ctx, sqlc.CreateTargetAuthorisationParams{
			TargetID: id, Scope: b, Reference: reference, RecordedBy: p.UserID, Now: now,
		}); err != nil {
			return err
		}
		if out, err = get(ctx, q, projectID, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, event(p, a, audit.ActionTargetAuthorised, meta, id, cur.Name, map[string]any{
			"authorisation_id": out.Authorisation.ID.String(),
		}))
	})
	if err != nil {
		return Target{}, err
	}
	return out, nil
}
