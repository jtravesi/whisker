// Package testusers stores the test users of F-008: the accounts of a target
// that scans sign in as. Access is that of the project, and every change is
// written to the audit log in the same transaction.
//
// Their credentials are encrypted (SEC-40), and nothing here returns one:
// only which ones there are, who set them and when.
package testusers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

// MaxTestUsers of one target. The database has the same rule.
const MaxTestUsers = 2

var (
	// ErrNotFound: no such test user in this target.
	ErrNotFound = errors.New("test user not found")
	// ErrNameTaken: the other test user of the target has that name.
	ErrNameTaken = errors.New("test user name already exists")
	// ErrLimit: the target has MaxTestUsers already.
	ErrLimit = errors.New("too many test users")
	// ErrChanged: the test user is not in the version the person saw.
	ErrChanged = errors.New("test user has changed")
	// ErrInUse: a scan that signs in as it is queued or running.
	ErrInUse = errors.New("test user is used by a scan")
)

// TestUser is an account of a target, without its credentials.
type TestUser struct {
	ID          uuid.UUID
	Name        string
	Method      signin.Method
	Settings    signin.Settings
	Credentials []Credential
	// Readable is false when a credential was encrypted with another key:
	// they have to be typed again.
	Readable bool
	// Version grows with every edit.
	Version   int32
	CreatedBy string
	CreatedAt time.Time
	UpdatedAt time.Time

	// LastTest is nil when it is not tested.
	LastTest *LastTest
	// UsedBy is the first scan that signs in as it and has not ended, or nil.
	UsedBy *UsedBy
	// LastCode is the number of the last one-time code that was used.
	LastCode int64

	kinds map[signin.Kind]bool
}

// UsedBy is a scan that uses a test user. It can be cancelled already, while
// its worker stops it.
type UsedBy struct {
	ID     uuid.UUID
	Number int32
	Status string
}

// LastTest is how the last login test goes, or ended.
type LastTest struct {
	Status string
	By     string
	// At is when it ended, or when somebody asked for it.
	At time.Time
}

// Credential says that one is set.
type Credential struct {
	Kind  signin.Kind
	SetBy string
	SetAt time.Time
}

// File is an uploaded client certificate with its password, which is used to
// open it and then forgotten.
type File struct {
	Content  []byte
	Password signin.Secret
}

// Opener opens an uploaded certificate (*signin.Opener).
type Opener interface {
	Open(ctx context.Context, file []byte, password signin.Secret) (signin.OpenedCertificate, error)
}

// Service implements test users.
type Service struct {
	pool   *pgxpool.Pool
	box    *secrets.Box
	opener Opener
	now    func() time.Time
}

// NewService returns a test users service that encrypts with box and opens
// certificates with opener.
func NewService(pool *pgxpool.Pool, box *secrets.Box, opener Opener) *Service {
	return &Service{pool: pool, box: box, opener: opener, now: time.Now}
}

// read runs fn on one snapshot, after checking that p has the role in the
// project and that the target is one of its own.
func (s *Service) read(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID, role projects.Role, fn func(q *sqlc.Queries, a projects.Access) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.CheckAccess(ctx, q, p, projectID)
		if err != nil {
			return err
		}
		if !a.Allows(role) {
			return projects.ErrForbidden
		}
		if _, err := targets.Load(ctx, q, projectID, targetID); err != nil {
			return err
		}
		return fn(q, a)
	})
}

// change runs fn with the project locked, after checking that it is active
// and p manages it. Test users and targets are only written under that lock.
func (s *Service) change(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID, fn func(q *sqlc.Queries, a projects.Access, t targets.Target) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleManager)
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
		return fn(q, a, t)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.ConstraintName {
		case "target_test_users_name_key":
			return ErrNameTaken
		case "target_test_users_slot_key":
			return ErrLimit
		}
	}
	return err
}

// List returns the test users of a target. Viewers can call it: what they
// may see of each one is up to the caller.
func (s *Service) List(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID) ([]TestUser, error) {
	var out []TestUser
	err := s.read(ctx, p, projectID, targetID, projects.RoleViewer, func(q *sqlc.Queries, _ projects.Access) (err error) {
		out, err = s.load(ctx, q, targetID, nil)
		return err
	})
	return out, err
}

// Get returns a test user with its settings, for those who can change them.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID) (TestUser, error) {
	var out TestUser
	err := s.read(ctx, p, projectID, targetID, projects.RoleManager, func(q *sqlc.Queries, _ projects.Access) (err error) {
		out, err = s.get(ctx, q, targetID, id)
		return err
	})
	return out, err
}

func (s *Service) get(ctx context.Context, q *sqlc.Queries, targetID, id uuid.UUID) (TestUser, error) {
	us, err := s.load(ctx, q, targetID, &id)
	if err != nil {
		return TestUser{}, err
	}
	if len(us) == 0 {
		return TestUser{}, ErrNotFound
	}
	return us[0], nil
}

// Load returns a test user of a target that the caller may see.
func Load(ctx context.Context, q *sqlc.Queries, box *secrets.Box, targetID, id uuid.UUID, now time.Time) (TestUser, error) {
	return (&Service{box: box, now: func() time.Time { return now }}).get(ctx, q, targetID, id)
}

// stopFor is how long a cancelled scan may still use its test user, if its
// worker does not say that it has stopped. The gateway ends its access before.
const stopFor = 2 * time.Minute

func (s *Service) load(ctx context.Context, q *sqlc.Queries, targetID uuid.UUID, id *uuid.UUID) ([]TestUser, error) {
	rows, err := q.ListTestUsers(ctx, sqlc.ListTestUsersParams{TargetID: targetID, ID: id, UnseenSince: s.now().Add(-stopFor)})
	if err != nil {
		return nil, err
	}
	out := make([]TestUser, len(rows))
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		t := r.TargetTestUser
		out[i] = TestUser{
			ID: t.ID, Name: t.Name, Method: signin.Method(t.Method), Readable: true, Version: t.Version,
			CreatedBy: r.CreatedByUsername, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, LastCode: t.LastCode, kinds: map[signin.Kind]bool{},
		}
		if err := json.Unmarshal(t.Settings, &out[i].Settings); err != nil {
			return nil, fmt.Errorf("settings of a test user: %w", err)
		}
		if r.ScanID != nil && r.ScanNumber != nil && r.ScanStatus != nil {
			out[i].UsedBy = &UsedBy{ID: *r.ScanID, Number: *r.ScanNumber, Status: *r.ScanStatus}
		}
		if r.LoginTestStatus != nil && r.LoginTestBy != nil && r.LoginTestAskedAt != nil {
			out[i].LastTest = &LastTest{Status: *r.LoginTestStatus, By: *r.LoginTestBy, At: *r.LoginTestAskedAt}
			if r.LoginTestEndedAt != nil {
				out[i].LastTest.At = *r.LoginTestEndedAt
			}
		}
		ids[i] = t.ID
	}
	if len(ids) == 0 {
		return out, nil
	}
	creds, err := q.ListTestUserCredentials(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, r := range creds {
		c := r.TargetTestUserCredential
		u := &out[slices.Index(ids, c.TestUserID)]
		k := signin.Kind(c.Kind)
		_, err := s.box.Open(c.Value, boundTo(c.TestUserID, k))
		u.kinds[k] = err == nil
		u.Readable = u.Readable && err == nil
		u.Credentials = append(u.Credentials, Credential{Kind: k, SetBy: r.SetByUsername, SetAt: c.SetAt})
	}
	return out, nil
}

// boundTo ties an encrypted credential to its place, so that it is of no use
// in another row.
func boundTo(id uuid.UUID, k signin.Kind) []byte {
	return []byte("test-user:" + id.String() + ":" + string(k))
}

// open opens the uploaded certificate, if there is one. It runs before the
// transaction, which would keep the project locked meanwhile, and only for
// somebody who may change the target: it takes a process.
func (s *Service) open(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID, id *uuid.UUID, file *File) (*signin.OpenedCertificate, error) {
	if file == nil {
		return nil, nil
	}
	err := s.read(ctx, p, projectID, targetID, projects.RoleManager, func(q *sqlc.Queries, a projects.Access) error {
		if a.Archived {
			return projects.ErrArchived
		}
		if id == nil {
			return nil
		}
		_, err := s.get(ctx, q, targetID, *id)
		return err
	})
	if err != nil {
		return nil, err
	}
	c, err := s.opener.Open(ctx, file.Content, file.Password)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// signInTarget is what signing in has to know about a target.
func signInTarget(startURL string, sc scope.Scope) (signin.Target, error) {
	start, err := scope.ParseURL(startURL)
	if err != nil {
		return signin.Target{}, fmt.Errorf("start URL of the target: %w", err)
	}
	return signin.Target{Start: start.Host, Secure: strings.HasPrefix(start.Text, "https:"), Scope: sc}, nil
}

func event(p auth.Principal, a projects.Access, action audit.Action, meta auth.RequestMeta, t targets.Target, u TestUser, fields []string) audit.Event {
	d := map[string]any{
		"target_id": t.ID.String(), "target_name": t.Name,
		"test_user_id": u.ID.String(), "test_user_name": u.Name, "method": string(u.Method),
	}
	if fields != nil {
		d["fields"] = fields
	}
	return projects.AuditEvent(p, a, action, meta, d)
}

// Add adds a test user to a target of an active project.
func (s *Service) Add(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID, in signin.Input, file *File, meta auth.RequestMeta) (TestUser, error) {
	cert, err := s.open(ctx, p, projectID, targetID, nil, file)
	if err != nil {
		return TestUser{}, err
	}
	var out TestUser
	err = s.change(ctx, p, projectID, targetID, func(q *sqlc.Queries, a projects.Access, t targets.Target) error {
		st, err := signInTarget(t.StartURL, t.Scope)
		if err != nil {
			return err
		}
		others, err := s.load(ctx, q, targetID, nil)
		if err != nil {
			return err
		}
		if len(others) >= MaxTestUsers {
			return ErrLimit
		}
		r, err := in.Normalise(st, cert, nil)
		if err != nil {
			return err
		}
		settings, err := json.Marshal(r.Settings)
		if err != nil {
			return err
		}
		id, now := uuid.New(), s.now()
		if err := q.CreateTestUser(ctx, sqlc.CreateTestUserParams{
			ID: id, TargetID: targetID, Name: r.Name, Method: string(r.Method), Settings: settings, CreatedBy: p.UserID, Now: now,
		}); err != nil {
			return err
		}
		if err := s.put(ctx, q, p, id, r, now); err != nil {
			return err
		}
		if out, err = s.get(ctx, q, targetID, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, event(p, a, audit.ActionTestUserAdded, meta, t, out, nil))
	})
	if err != nil {
		return TestUser{}, err
	}
	return out, nil
}

// put stores the new credentials and deletes those that are not used now.
func (s *Service) put(ctx context.Context, q *sqlc.Queries, p auth.Principal, id uuid.UUID, r signin.Result, now time.Time) error {
	keep := make([]string, 0, len(r.Keep)+len(r.Set))
	for _, k := range r.Keep {
		keep = append(keep, string(k))
	}
	for k, v := range r.Set {
		keep = append(keep, string(k))
		if err := q.PutTestUserCredential(ctx, sqlc.PutTestUserCredentialParams{
			TestUserID: id, Kind: string(k), Value: s.box.Seal([]byte(v.Reveal()), boundTo(id, k)), SetBy: p.UserID, Now: now,
		}); err != nil {
			return err
		}
	}
	return q.DeleteOtherTestUserCredentials(ctx, sqlc.DeleteOtherTestUserCredentialsParams{TestUserID: id, Keep: keep})
}

// Update edits a test user the person saw in the given version. A credential
// that is left empty stays as it was, unless it would be sent somewhere new.
func (s *Service) Update(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID, version int32, in signin.Input, file *File, meta auth.RequestMeta) (TestUser, error) {
	cert, err := s.open(ctx, p, projectID, targetID, &id, file)
	if err != nil {
		return TestUser{}, err
	}
	var out TestUser
	err = s.change(ctx, p, projectID, targetID, func(q *sqlc.Queries, a projects.Access, t targets.Target) error {
		st, err := signInTarget(t.StartURL, t.Scope)
		if err != nil {
			return err
		}
		cur, err := s.get(ctx, q, targetID, id)
		if err != nil {
			return err
		}
		if cur.Version != version {
			return ErrChanged
		}
		if cur.UsedBy != nil {
			return ErrInUse
		}
		r, err := in.Normalise(st, cert, &signin.Saved{Method: cur.Method, Settings: cur.Settings, Kinds: cur.kinds})
		if err != nil {
			return err
		}
		fields, err := changed(cur, r)
		if err != nil {
			return err
		}
		if len(fields) == 0 {
			out = cur
			return nil
		}
		settings, err := json.Marshal(r.Settings)
		if err != nil {
			return err
		}
		now := s.now()
		// What its login test tried is not there any more.
		if _, err := targets.DropLoginTests(ctx, q, p, a, targets.LoginTests{Target: targetID, TestUser: &id}, now, meta); err != nil {
			return err
		}
		if err := q.UpdateTestUser(ctx, sqlc.UpdateTestUserParams{ID: id, Name: r.Name, Method: string(r.Method), Settings: settings, Now: now}); err != nil {
			return err
		}
		if err := s.put(ctx, q, p, id, r, now); err != nil {
			return err
		}
		if out, err = s.get(ctx, q, targetID, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, event(p, a, audit.ActionTestUserUpdated, meta, t, out, fields))
	})
	if err != nil {
		return TestUser{}, err
	}
	return out, nil
}

// changed names what differs, for the audit log: the settings as the API
// calls them, and the credentials that were set or removed.
func changed(cur TestUser, r signin.Result) ([]string, error) {
	var out []string
	if cur.Name != r.Name {
		out = append(out, "name")
	}
	if cur.Method != r.Method {
		out = append(out, "method")
	}
	old, err := parts(cur.Settings)
	if err != nil {
		return nil, err
	}
	next, err := parts(r.Settings)
	if err != nil {
		return nil, err
	}
	for k, v := range next {
		if !bytes.Equal(old[k], v) {
			out = append(out, k)
		}
	}
	for k := range old {
		if _, ok := next[k]; !ok {
			out = append(out, k)
		}
	}
	for k := range r.Set {
		out = append(out, string(k))
	}
	for k := range cur.kinds {
		if _, set := r.Set[k]; !set && !slices.Contains(r.Keep, k) {
			out = append(out, string(k))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func parts(s signin.Settings) (map[string]json.RawMessage, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var out map[string]json.RawMessage
	return out, json.Unmarshal(b, &out)
}

// Delete deletes a test user with its credentials.
func (s *Service) Delete(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID, meta auth.RequestMeta) error {
	return s.change(ctx, p, projectID, targetID, func(q *sqlc.Queries, a projects.Access, t targets.Target) error {
		u, err := s.get(ctx, q, targetID, id)
		if err != nil {
			return err
		}
		if u.UsedBy != nil {
			return ErrInUse
		}
		if _, err := targets.DropLoginTests(ctx, q, p, a, targets.LoginTests{Target: targetID, TestUser: &id}, s.now(), meta); err != nil {
			return err
		}
		if err := q.DeleteTestUser(ctx, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, s.now(), event(p, a, audit.ActionTestUserDeleted, meta, t, u, nil))
	})
}
