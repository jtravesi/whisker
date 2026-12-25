package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

func (f *fakeAuth) SetupMFA(context.Context, auth.Principal) (auth.MFASetup, error) {
	return auth.MFASetup{Secret: "JBSWY3DPEHPK3PXP", OtpauthURI: "otpauth://totp/whisker:root?secret=JBSWY3DPEHPK3PXP"}, nil
}

func (f *fakeAuth) ConfirmMFA(context.Context, auth.Principal, string, auth.RequestMeta) error {
	return nil
}

func (f *fakeAuth) ChangePassword(context.Context, auth.Principal, string, string, auth.RequestMeta) error {
	return nil
}

var listedUser = sqlc.User{
	ID: uuid.MustParse("6f1c2b1e-0000-4000-8000-000000000003"), Username: "lucas", GlobalRole: "user",
	PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
	MfaEnabled:   true, MfaSecret: []byte("encrypted-seed"), CreatedAt: time.Now(),
}

func (f *fakeAuth) ListUsers(context.Context) ([]sqlc.User, error) {
	return []sqlc.User{listedUser}, nil
}

func (f *fakeAuth) UpdateUser(context.Context, uuid.UUID, uuid.UUID, auth.UserUpdate, auth.RequestMeta) (sqlc.User, error) {
	return sqlc.User{}, auth.ErrUserNotFound
}

func (f *fakeAuth) SetDisabled(_ context.Context, actor, id uuid.UUID, _ bool, _ auth.RequestMeta) (sqlc.User, error) {
	if actor == id {
		return sqlc.User{}, auth.ErrSelfLockout
	}
	return listedUser, nil
}

// Every Admin operation refuses a non-admin session (SEC-30, SEC-32).
func TestAdminOperationsRefuseNonAdmins(t *testing.T) {
	spec, err := GetSwagger()
	if err != nil {
		t.Fatal(err)
	}
	policies, err := policiesFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	h := newAuthRouter(t, &fakeAuth{})
	param := regexp.MustCompile(`\{[^}]+\}`)
	checked := 0
	for key, p := range policies {
		if !p.admin {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		path = param.ReplaceAllString(path, uuid.NewString())
		rec := serve(h, method, path, "", withCookie("tok-alice"), withHeader(csrfHeader, "csrf-alice"))
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "forbidden" {
			t.Errorf("%s as non-admin: %d %q, want 403 forbidden", key, rec.Code, errorCode(t, rec))
		}
		checked++
	}
	if checked < 9 {
		t.Fatalf("only %d admin operations found", checked)
	}
}

func TestRestrictedSessionCanFinishSetup(t *testing.T) {
	h := newAuthRouter(t, &fakeAuth{})
	auth := []reqOpt{withCookie("tok-root"), withHeader(csrfHeader, "csrf-root")}
	cases := []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPost, "/api/v1/auth/mfa/setup", "", http.StatusOK},
		{http.MethodPost, "/api/v1/auth/mfa/confirm", `{"code":"123456"}`, http.StatusNoContent},
		{http.MethodPost, "/api/v1/auth/password", `{"current_password":"a","new_password":"b"}`, http.StatusNoContent},
		{http.MethodPost, "/api/v1/auth/mfa/disable", `{"password":"a","code":"123456"}`, http.StatusForbidden},
		{http.MethodGet, "/api/v1/users", "", http.StatusForbidden},
	}
	for _, c := range cases {
		rec := serve(h, c.method, c.path, c.body, auth...)
		if rec.Code != c.status {
			t.Errorf("%s %s: %d (%s), want %d", c.method, c.path, rec.Code, rec.Body, c.status)
		}
		if c.status == http.StatusForbidden && errorCode(t, rec) != "restricted" {
			t.Errorf("%s %s: error %q, want restricted", c.method, c.path, errorCode(t, rec))
		}
	}
}

func TestNewStateChangingRoutesNeedCSRF(t *testing.T) {
	admin := auth.Principal{UserID: uuid.New(), Username: "maria", Role: auth.RoleAdmin, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-maria"}
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-alice": alice, "tok-maria": admin}}
	h := newAuthRouter(t, fa)
	id := uuid.NewString()
	for _, c := range []struct{ method, path, token string }{
		{http.MethodPost, "/api/v1/auth/mfa/setup", "tok-alice"},
		{http.MethodPost, "/api/v1/auth/password", "tok-alice"},
		{http.MethodPost, "/api/v1/users", "tok-maria"},
		{http.MethodPatch, "/api/v1/users/" + id, "tok-maria"},
		{http.MethodPost, "/api/v1/users/" + id + "/disable", "tok-maria"},
		{http.MethodPost, "/api/v1/users/" + id + "/reset-password", "tok-maria"},
	} {
		rec := serve(h, c.method, c.path, `{}`, withCookie(c.token))
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "csrf" {
			t.Errorf("%s %s without CSRF: %d %q", c.method, c.path, rec.Code, errorCode(t, rec))
		}
	}
}

func TestUserIDValidationAndErrors(t *testing.T) {
	admin := auth.Principal{UserID: uuid.New(), Username: "maria", Role: auth.RoleAdmin, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-maria"}
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-maria": admin}}
	h := newAuthRouter(t, fa)
	opts := []reqOpt{withCookie("tok-maria"), withHeader(csrfHeader, "csrf-maria")}

	if rec := serve(h, http.MethodPatch, "/api/v1/users/not-a-uuid", `{"display_name":"x"}`, opts...); rec.Code != http.StatusBadRequest {
		t.Errorf("non-UUID id: %d, want 400", rec.Code)
	}
	if rec := serve(h, http.MethodPatch, "/api/v1/users/"+uuid.NewString(), `{"display_name":"x"}`, opts...); rec.Code != http.StatusNotFound {
		t.Errorf("unknown id: %d, want 404", rec.Code)
	}
	if rec := serve(h, http.MethodPatch, "/api/v1/users/"+uuid.NewString(), `{}`, opts...); rec.Code != http.StatusBadRequest {
		t.Errorf("empty update: %d, want 400", rec.Code)
	}
	rec := serve(h, http.MethodPost, "/api/v1/users/"+admin.UserID.String()+"/disable", "", opts...)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "self_lockout" {
		t.Errorf("self-disable: %d %q, want 409 self_lockout", rec.Code, errorCode(t, rec))
	}
}

func TestUserResponsesCarryNoSecrets(t *testing.T) {
	admin := auth.Principal{UserID: uuid.New(), Username: "maria", Role: auth.RoleAdmin, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-maria"}
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-maria": admin}}
	h := newAuthRouter(t, fa)
	opts := []reqOpt{withCookie("tok-maria"), withHeader(csrfHeader, "csrf-maria")}

	for _, rec := range []string{
		serve(h, http.MethodGet, "/api/v1/users", "", opts...).Body.String(),
		serve(h, http.MethodPost, "/api/v1/users/"+listedUser.ID.String()+"/disable", "", opts...).Body.String(),
	} {
		var generic any
		if err := json.Unmarshal([]byte(rec), &generic); err != nil {
			t.Fatalf("invalid JSON %s", rec)
		}
		for _, bad := range []string{"password_hash", "mfa_secret", "argon2id", "encrypted-seed", "ZW5jcnlwdGVkLXNlZWQ"} {
			if strings.Contains(rec, bad) {
				t.Errorf("response contains %q: %s", bad, rec)
			}
		}
	}
}

type fakeAudit struct{ last audit.Filter }

func (f *fakeAudit) Search(_ context.Context, flt audit.Filter) ([]sqlc.SearchAuditEventsRow, error) {
	f.last = flt
	return []sqlc.SearchAuditEventsRow{{ID: 7, At: time.Now(), Action: "login", Outcome: "success", Details: []byte("{}")}}, nil
}

func (f *fakeAudit) Count(context.Context, audit.Filter) (int64, error) { return 214, nil }

func TestAuditEventsIncludeTotal(t *testing.T) {
	admin := auth.Principal{UserID: uuid.New(), Username: "maria", Role: auth.RoleAdmin, Restrictions: []auth.Restriction{}, CSRFToken: "csrf-maria"}
	fa := &fakeAuth{sessions: map[string]auth.Principal{"tok-maria": admin}}
	ar := &fakeAudit{}
	h, err := NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), NewServer(fa, ar, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil), fa, RouterConfig{Projects: &fakeProjects{}})
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(h, http.MethodGet, "/api/v1/audit-events?action=login&limit=1&before_id=9", "", withCookie("tok-maria"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var body AuditEventList
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 214 || len(body.Events) != 1 || body.NextBeforeId == nil || *body.NextBeforeId != 7 {
		t.Fatalf("body = %+v", body)
	}
	if ar.last.Action != "login" || ar.last.BeforeID != 9 || ar.last.Limit != 1 {
		t.Fatalf("filter passed = %+v", ar.last)
	}
}
