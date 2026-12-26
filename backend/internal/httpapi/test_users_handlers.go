package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// TestUserService is the part of *testusers.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type TestUserService interface {
	List(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID) ([]testusers.TestUser, error)
	Get(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID) (testusers.TestUser, error)
	Add(ctx context.Context, p auth.Principal, projectID, targetID uuid.UUID, in signin.Input, file *testusers.File, meta auth.RequestMeta) (testusers.TestUser, error)
	Update(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID, version int32, in signin.Input, file *testusers.File, meta auth.RequestMeta) (testusers.TestUser, error)
	Delete(ctx context.Context, p auth.Principal, projectID, targetID, id uuid.UUID, meta auth.RequestMeta) error
}

// testUserErrorResponse is the error response of every test user operation,
// like projectErrorResponse.
type testUserErrorResponse struct {
	status int
	body   TestUserError
}

func (e testUserErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(e.body)
}

func (e testUserErrorResponse) VisitListTestUsersResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e testUserErrorResponse) VisitGetTestUserResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e testUserErrorResponse) VisitAddTestUserResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e testUserErrorResponse) VisitUpdateTestUserResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e testUserErrorResponse) VisitDeleteTestUserResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

// testUserError maps a domain error to its response. Unknown errors return
// false and become a generic 500 (SEC-53).
func testUserError(err error) (testUserErrorResponse, bool) {
	var invalid *signin.InvalidError
	if errors.As(err, &invalid) {
		fields := make([]TestUserFieldError, 0, len(invalid.Fields))
		for _, f := range invalid.Fields {
			fields = append(fields, TestUserFieldError{
				Field: TestUserFieldErrorField(f.Field), Index: f.Index, Reason: TestUserFieldErrorReason(f.Reason), Detail: optional(f.Detail),
			})
		}
		return testUserErrorResponse{http.StatusBadRequest, TestUserError{Error: "invalid_test_user", Fields: &fields}}, true
	}
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{testusers.ErrNotFound, http.StatusNotFound, "not found"},
		{testusers.ErrNameTaken, http.StatusConflict, "name_taken"},
		{testusers.ErrLimit, http.StatusConflict, "test_user_limit"},
		{testusers.ErrChanged, http.StatusConflict, "test_user_changed"},
		{testusers.ErrInUse, http.StatusConflict, "test_user_in_use"},
		{signin.ErrBusy, http.StatusServiceUnavailable, "busy"},
	} {
		if errors.Is(err, c.err) {
			return testUserErrorResponse{c.status, TestUserError{Error: c.code}}, true
		}
	}
	// Those of its target and its project.
	if r, ok := targetError(err); ok {
		return testUserErrorResponse{r.status, TestUserError{Error: r.body.Error}}, true
	}
	return testUserErrorResponse{}, false
}

var badTestUserRequest = testUserErrorResponse{http.StatusBadRequest, TestUserError{Error: "invalid request"}}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func fromTargetHosts(hosts []TargetHost) []scope.Host {
	out := make([]scope.Host, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, scope.Host{Name: h.Host, Port: h.Port})
	}
	return out
}

// testUserInput takes what a person wrote. What the contract says that is
// only in answers is left out.
func testUserInput(name string, method SignInMethod, s SignInSettings, c *SignInCredentials) (signin.Input, *testusers.File) {
	in := signin.Input{Name: name, Method: signin.Method(method), Settings: signin.Settings{Username: text(s.Username)}}
	out := &in.Settings
	if v := s.LoginPage; v != nil {
		out.Page = &signin.Page{URL: v.Url}
		if v.Steps != nil {
			for _, st := range *v.Steps {
				step := signin.Step{Action: signin.Action(st.Action), Selector: text(st.Selector)}
				if st.Seconds != nil {
					step.Seconds = *st.Seconds
				}
				out.Page.Steps = append(out.Page.Steps, step)
			}
		}
	}
	if v := s.LoginRequest; v != nil {
		out.Request = &signin.Request{HTTPMethod: string(v.HttpMethod), URL: v.Url, OpenFirst: text(v.OpenFirst), JSON: v.Format == Json, Body: v.Body}
		if v.Token != nil {
			out.Request.Token = &signin.AnswerToken{Location: v.Token.Location, Header: v.Token.Header}
		}
	}
	if v := s.Oauth2; v != nil {
		out.OAuth = &signin.OAuth{
			TokenURL: v.TokenUrl, PasswordGrant: v.Grant == SignInOAuthGrantPassword, ClientID: v.ClientId, Scopes: text(v.Scopes),
			BasicHeader: v.ClientAuth == SignInOAuthClientAuthBasic,
		}
	}
	if v := s.HttpAuth; v != nil {
		out.HTTP = &signin.HTTPAuth{Scheme: signin.Scheme(v.Scheme), Domain: text(v.Domain)}
	}
	if v := s.Token; v != nil {
		out.Tokens = &signin.Tokens{Hosts: fromTargetHosts(v.Hosts)}
		for _, i := range v.Items {
			out.Tokens.Items = append(out.Tokens.Items, signin.TokenItem{Cookie: i.Kind == SignInTokensItemsKindCookie, Name: i.Name})
		}
	}
	if v := s.RecordedScript; v != nil {
		out.Script = &signin.Script{FileName: text(v.FileName)}
	}
	if v := s.Totp; v != nil {
		out.TOTP = &signin.TOTP{Algorithm: string(v.Algorithm), Digits: v.Digits, Period: v.Period}
	}
	if v := s.Certificate; v != nil {
		out.Certificate = &signin.Certificate{Hosts: fromTargetHosts(v.Hosts)}
	}
	if v := s.Check; v != nil {
		out.Check = &signin.Check{URL: v.Url, Text: v.Text, SignedOut: v.Shown == SignInCheckShownSignedOut}
	}
	if c == nil {
		return in, nil
	}
	secret := func(s *string) signin.Secret { return signin.Secret(text(s)) }
	list := func(l *[]string) (out []signin.Secret) {
		if l != nil {
			for _, v := range *l {
				out = append(out, signin.Secret(v))
			}
		}
		return out
	}
	in.Credentials = signin.Credentials{
		Password: secret(c.Password), ClientSecret: secret(c.ClientSecret), TOTPSeed: secret(c.TotpSeed), Script: secret(c.Script),
		StepValues: list(c.StepValues), TokenValues: list(c.TokenValues),
	}
	if c.Certificate == nil {
		return in, nil
	}
	return in, &testusers.File{Content: c.Certificate.File, Password: secret(c.Certificate.Password)}
}

func toSignInSettings(s signin.Settings) SignInSettings {
	out := SignInSettings{Username: optional(s.Username)}
	if v := s.Page; v != nil {
		out.LoginPage = &SignInPage{Url: v.URL}
		if len(v.Steps) > 0 {
			steps := make([]SignInStep, 0, len(v.Steps))
			for _, st := range v.Steps {
				step := SignInStep{Action: SignInStepAction(st.Action), Selector: optional(st.Selector)}
				if st.Seconds > 0 {
					step.Seconds = &st.Seconds
				}
				steps = append(steps, step)
			}
			out.LoginPage.Steps = &steps
		}
	}
	if v := s.Request; v != nil {
		r := SignInRequest{HttpMethod: SignInRequestHttpMethod(v.HTTPMethod), Url: v.URL, OpenFirst: optional(v.OpenFirst), Format: Form, Body: v.Body}
		if v.JSON {
			r.Format = Json
		}
		if v.Token != nil {
			r.Token = &struct {
				Header   string `json:"header"`
				Location string `json:"location"`
			}{Header: v.Token.Header, Location: v.Token.Location}
		}
		out.LoginRequest = &r
	}
	if v := s.OAuth; v != nil {
		o := SignInOAuth{TokenUrl: v.TokenURL, Grant: SignInOAuthGrantClientCredentials, ClientId: v.ClientID, Scopes: optional(v.Scopes), ClientAuth: SignInOAuthClientAuthBody}
		if v.PasswordGrant {
			o.Grant = SignInOAuthGrantPassword
		}
		if v.BasicHeader {
			o.ClientAuth = SignInOAuthClientAuthBasic
		}
		out.Oauth2 = &o
	}
	if v := s.HTTP; v != nil {
		out.HttpAuth = &SignInHttpAuth{Scheme: SignInHttpAuthScheme(v.Scheme), Domain: optional(v.Domain), Host: &TargetHost{Host: v.Host.Name, Port: v.Host.Port}}
	}
	if v := s.Tokens; v != nil {
		t := SignInTokens{Hosts: toTargetHosts(v.Hosts)}
		for _, i := range v.Items {
			item := struct {
				ExpiresAt *time.Time            `json:"expires_at,omitempty"`
				Kind      SignInTokensItemsKind `json:"kind"`
				Name      string                `json:"name"`
			}{ExpiresAt: i.ExpiresAt, Kind: SignInTokensItemsKindHeader, Name: i.Name}
			if i.Cookie {
				item.Kind = SignInTokensItemsKindCookie
			}
			t.Items = append(t.Items, item)
		}
		out.Token = &t
	}
	if v := s.Script; v != nil {
		marks := make([]SignInScriptMarks, 0, len(v.Marks))
		for _, m := range v.Marks {
			marks = append(marks, SignInScriptMarks(m))
		}
		out.RecordedScript = &SignInScript{FileName: &v.FileName, Statements: &v.Statements, Marks: &marks}
	}
	if v := s.TOTP; v != nil {
		out.Totp = &SignInTotp{Algorithm: SignInTotpAlgorithm(v.Algorithm), Digits: v.Digits, Period: v.Period}
	}
	if v := s.Certificate; v != nil {
		out.Certificate = &SignInCertificate{Hosts: toTargetHosts(v.Hosts), Subject: &v.Subject, Issuer: &v.Issuer, ExpiresAt: &v.NotAfter}
	}
	if v := s.Check; v != nil {
		out.Check = &SignInCheck{Url: v.URL, Text: v.Text, Shown: SignInCheckShownSignedIn}
		if v.SignedOut {
			out.Check.Shown = SignInCheckShownSignedOut
		}
	}
	return out
}

func toTestUser(u testusers.TestUser) TestUser {
	out := TestUser{
		Id: u.ID, Name: u.Name, Method: SignInMethod(u.Method), Settings: toSignInSettings(u.Settings), Credentials: []TestUserCredential{},
		CredentialsReadable: u.Readable, Version: u.Version, CreatedBy: u.CreatedBy, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
	for _, c := range u.Credentials {
		kind, name, _ := strings.Cut(string(c.Kind), ":")
		out.Credentials = append(out.Credentials, TestUserCredential{Kind: TestUserCredentialKind(kind), Name: optional(name), SetBy: c.SetBy, SetAt: c.SetAt})
	}
	return out
}

// ListTestUsers returns the test users of a target, without their settings:
// Viewers and Analysts must not see them, but for when they stop working.
func (s *Server) ListTestUsers(ctx context.Context, req ListTestUsersRequestObject) (ListTestUsersResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	us, err := s.testUsers.List(ctx, p, req.ProjectId, req.TargetId)
	if r, ok := testUserError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]TestUserSummary, 0, len(us))
	for _, u := range us {
		s := TestUserSummary{Id: u.ID, Name: u.Name, Method: SignInMethod(u.Method), Version: u.Version, CredentialsReadable: u.Readable}
		if by := u.UsedBy; by != nil {
			s.InUseBy = &TestUserScan{Id: by.ID, Number: int(by.Number), Status: ScanStatus(by.Status)}
		}
		s.TokenExpiresAt = u.Settings.TokenExpiry()
		if c := u.Settings.Certificate; c != nil {
			s.CertificateExpiresAt = &c.NotAfter
		}
		if l := u.LastTest; l != nil {
			s.LastLoginTest = &struct {
				At     time.Time       `json:"at"`
				By     string          `json:"by"`
				Status LoginTestStatus `json:"status"`
			}{At: l.At, By: l.By, Status: LoginTestStatus(l.Status)}
		}
		out = append(out, s)
	}
	return ListTestUsers200JSONResponse{TestUsers: out}, nil
}

// GetTestUser returns one test user with its settings.
func (s *Server) GetTestUser(ctx context.Context, req GetTestUserRequestObject) (GetTestUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.testUsers.Get(ctx, p, req.ProjectId, req.TargetId, req.TestUserId)
	if r, ok := testUserError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetTestUser200JSONResponse(toTestUser(u)), nil
}

// AddTestUser adds a test user to a target.
func (s *Server) AddTestUser(ctx context.Context, req AddTestUserRequestObject) (AddTestUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil {
		return badTestUserRequest, nil
	}
	in, file := testUserInput(b.Name, b.Method, b.Settings, b.Credentials)
	u, err := s.testUsers.Add(ctx, p, req.ProjectId, req.TargetId, in, file, requestMeta(ctx))
	if r, ok := testUserError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return AddTestUser201JSONResponse(toTestUser(u)), nil
}

// UpdateTestUser edits a test user.
func (s *Server) UpdateTestUser(ctx context.Context, req UpdateTestUserRequestObject) (UpdateTestUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil {
		return badTestUserRequest, nil
	}
	in, file := testUserInput(b.Name, b.Method, b.Settings, b.Credentials)
	u, err := s.testUsers.Update(ctx, p, req.ProjectId, req.TargetId, req.TestUserId, b.Version, in, file, requestMeta(ctx))
	if r, ok := testUserError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateTestUser200JSONResponse(toTestUser(u)), nil
}

// DeleteTestUser deletes a test user with its credentials.
func (s *Server) DeleteTestUser(ctx context.Context, req DeleteTestUserRequestObject) (DeleteTestUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.testUsers.Delete(ctx, p, req.ProjectId, req.TargetId, req.TestUserId, requestMeta(ctx))
	if r, ok := testUserError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return DeleteTestUser204Response{}, nil
}
