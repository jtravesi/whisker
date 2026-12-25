package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/logintests"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

// LoginTestService is the part of *logintests.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type LoginTestService interface {
	Start(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID, meta auth.RequestMeta) (logintests.Test, error)
	Get(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID) (logintests.Test, error)
	Picture(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID) ([]byte, error)
	Cancel(ctx context.Context, p auth.Principal, projectID, targetID, testUserID uuid.UUID, meta auth.RequestMeta) error
}

// loginTestErrorResponse is the error response of every login test operation,
// like projectErrorResponse.
type loginTestErrorResponse struct {
	status int
	code   string
}

func (e loginTestErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(Error{Error: e.code})
}

func (e loginTestErrorResponse) VisitGetLoginTestResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e loginTestErrorResponse) VisitStartLoginTestResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e loginTestErrorResponse) VisitCancelLoginTestResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e loginTestErrorResponse) VisitGetLoginTestPictureResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

// loginTestError maps a domain error to its response. Unknown errors return
// false and become a generic 500 (SEC-53).
func loginTestError(err error) (loginTestErrorResponse, bool) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{testusers.ErrNotFound, http.StatusNotFound, "not found"},
		{logintests.ErrNotTested, http.StatusNotFound, "not found"},
		{logintests.ErrActive, http.StatusConflict, "login_test_active"},
		{logintests.ErrFinished, http.StatusConflict, "login_test_finished"},
		{logintests.ErrOutdated, http.StatusConflict, "test_user_outdated"},
		{logintests.ErrUnreadable, http.StatusConflict, "credentials_unreadable"},
		{logintests.ErrExpired, http.StatusConflict, "certificate_expired"},
	} {
		if errors.Is(err, c.err) {
			return loginTestErrorResponse{c.status, c.code}, true
		}
	}
	// Those of its target, as when a scan is launched, and of its project.
	if r, ok := scanError(err); ok {
		return loginTestErrorResponse(r), true
	}
	return loginTestErrorResponse{}, false
}

func toLoginTestAnswer(a engine.Answer) LoginTestAnswer {
	return LoginTestAnswer{Status: a.Status, Location: optional(a.Location)}
}

func toLoginTest(t logintests.Test) LoginTestResponseJSONResponse {
	out := LoginTestResponseJSONResponse{
		Id: t.ID, Status: LoginTestStatus(t.Status), StartedBy: t.StartedBy, CreatedAt: t.CreatedAt, StartedAt: t.StartedAt, FinishedAt: t.FinishedAt,
		TimeLimitSeconds: int(logintests.TimeLimit.Seconds()), Steps: []LoginTestStep{}, NeededRequests: []LoginTestRequest{}, HasPicture: t.HasPicture,
	}
	if t.Status == logintests.Queued {
		out.Ahead = &t.Ahead
	}
	for _, s := range t.Steps {
		st := LoginTestStep{Step: LoginTestStepStep(s.Step), State: LoginTestStepState(s.State)}
		if s.State == engine.Done {
			st.Milliseconds = &s.Millis
		}
		out.Steps = append(out.Steps, st)
	}
	o := t.Outcome
	if o == nil {
		return out
	}
	for _, n := range o.Needed {
		out.NeededRequests = append(out.NeededRequests, LoginTestRequest{Method: n.Method, Url: n.URL})
	}
	out.Position, out.Detail, out.Url, out.SessionEndsAt = o.Index, optional(o.Detail), optional(o.URL), o.Ends
	if o.Reason != "" {
		out.Reason = new(LoginTestReason(o.Reason))
	}
	if o.Gateway != "" {
		out.ConnectionProblem = new(LoginTestConnectionProblem(o.Gateway))
	}
	if o.Host != nil {
		out.Host = &TargetHost{Host: o.Host.Name, Port: o.Host.Port}
	}
	if p := o.Proof; p != nil {
		out.Proof = &LoginTestProof{
			Url: p.URL, Shows: optional(p.Shows), Lacks: optional(p.Lacks), SignInForm: p.SignInForm,
			With: toLoginTestAnswer(p.With), Without: toLoginTestAnswer(p.Without),
			Cookies: append([]string{}, p.Cookies...), Headers: append([]string{}, p.Headers...),
		}
	}
	return out
}

// GetLoginTest returns the last login test of a test user.
func (s *Server) GetLoginTest(ctx context.Context, req GetLoginTestRequestObject) (GetLoginTestResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.loginTests.Get(ctx, p, req.ProjectId, req.TargetId, req.TestUserId)
	if r, ok := loginTestError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetLoginTest200JSONResponse{toLoginTest(t)}, nil
}

// StartLoginTest asks for a login test.
func (s *Server) StartLoginTest(ctx context.Context, req StartLoginTestRequestObject) (StartLoginTestResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.loginTests.Start(ctx, p, req.ProjectId, req.TargetId, req.TestUserId, requestMeta(ctx))
	if r, ok := loginTestError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return StartLoginTest201JSONResponse{toLoginTest(t)}, nil
}

// CancelLoginTest cancels a login test that waits or runs.
func (s *Server) CancelLoginTest(ctx context.Context, req CancelLoginTestRequestObject) (CancelLoginTestResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.loginTests.Cancel(ctx, p, req.ProjectId, req.TargetId, req.TestUserId, requestMeta(ctx))
	if r, ok := loginTestError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return CancelLoginTest204Response{}, nil
}

// GetLoginTestPicture returns the last page of a login test.
func (s *Server) GetLoginTestPicture(ctx context.Context, req GetLoginTestPictureRequestObject) (GetLoginTestPictureResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.loginTests.Picture(ctx, p, req.ProjectId, req.TargetId, req.TestUserId)
	if r, ok := loginTestError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetLoginTestPicture200ImagepngResponse{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}
