package testusers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/secrets"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
)

// SignInLimit is how long signing in once may take.
const SignInLimit = 170 * time.Second

// Why a test user cannot sign in.
var (
	// ErrOutdated: the target changed, so the credentials would go somewhere
	// else (SEC-44).
	ErrOutdated = errors.New("the test user does not match its target")
	// ErrUnreadable: the credentials were encrypted with another key.
	ErrUnreadable = errors.New("credentials encrypted with another key")
	// ErrExpired: the client certificate is no longer valid.
	ErrExpired = errors.New("client certificate expired")
)

// Ready says why the test user cannot sign in to a target with this start URL
// and scope, or nil.
func (u TestUser) Ready(startURL string, sc scope.Scope, now time.Time) error {
	st, err := signInTarget(startURL, sc)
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

// SignInRequests are those that the last login test of a test user needed
// besides GET, HEAD and OPTIONS. A passive scan may send them too.
func SignInRequests(ctx context.Context, q *sqlc.Queries, id uuid.UUID) ([]gateway.Request, error) {
	b, err := q.GetLoginTestResult(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r struct {
		Needed []gateway.Request `json:"needed"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("result of a login test: %w", err)
	}
	return r.Needed, nil
}

// Account is a test user with its credentials, for a job that signs in as it.
type Account struct {
	TestUser
	creds map[signin.Kind]signin.Secret
}

// Open reads the credentials of a test user that is ready.
func Open(ctx context.Context, q *sqlc.Queries, box *secrets.Box, u TestUser) (Account, error) {
	rows, err := q.ListTestUserCredentials(ctx, []uuid.UUID{u.ID})
	if err != nil {
		return Account{}, err
	}
	a := Account{TestUser: u, creds: make(map[signin.Kind]signin.Secret, len(rows))}
	for _, r := range rows {
		k := signin.Kind(r.TargetTestUserCredential.Kind)
		v, err := box.Open(r.TargetTestUserCredential.Value, boundTo(u.ID, k))
		if err != nil {
			return Account{}, ErrUnreadable
		}
		a.creds[k] = signin.Secret(v)
	}
	return a, nil
}

// Allow adds to what the scope-gateway lets a job do what only it and the job
// may have: the certificate and the rest of the credentials.
func (a Account) Allow(s *gateway.Scan) error {
	handover, err := engine.Handover(a.creds)
	if err != nil {
		return err
	}
	s.Handover = handover
	s.OwnConnections = a.Settings.HTTP != nil && a.Settings.HTTP.Scheme == signin.SchemeNTLM
	if c := a.Settings.Certificate; c != nil {
		s.ClientCertificate = &gateway.ClientCertificate{Hosts: c.Hosts, PEM: gateway.Secret(a.creds[signin.KindCertificate].Reveal())}
	}
	return nil
}

// Config says how to sign in, without the credentials.
func (a Account) Config(startURL string, sc scope.Scope) engine.Config {
	return engine.Config{
		Method: a.Method, Settings: a.Settings, StartURL: startURL, Scope: sc, LastCode: a.LastCode,
		Seconds: int64(SignInLimit / time.Second),
	}
}

// Hider hides the credentials, and those of these one-time codes that it can
// hold.
func (a Account) Hider(codes []int64) *signin.Hider {
	h := &signin.Hider{}
	engine.ForJob(a.creds).HideIn(h)
	const most = 100
	for _, n := range codes[max(0, len(codes)-most):] {
		if c, err := a.Settings.TOTP.Code(a.creds[signin.KindTOTPSeed], n); err == nil {
			h.Add(c.Reveal())
		}
	}
	return h
}

// Codes leaves of the numbers of one-time codes that a job says it used those
// that can be: one that is not from since to now is not real, and would only
// stop the next logins.
func (a Account) Codes(said []int64, since, now time.Time) []int64 {
	t := a.Settings.TOTP
	if t == nil {
		return nil
	}
	var used []int64
	for _, n := range said {
		if n >= t.Counter(since)-1 && n <= t.Counter(now)+1 && !slices.Contains(used, n) {
			used = append(used, n)
		}
	}
	return used
}

// SaveCodes stores the number of the last one-time code that was used, so that
// no other login repeats it.
func (a Account) SaveCodes(ctx context.Context, q *sqlc.Queries, used []int64) error {
	if len(used) == 0 {
		return nil
	}
	return q.SetLastCode(ctx, sqlc.SetLastCodeParams{ID: a.ID, LastCode: slices.Max(used)})
}
