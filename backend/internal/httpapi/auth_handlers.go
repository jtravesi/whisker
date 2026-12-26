package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// AuthService is the part of *auth.Service the handlers use.
type AuthService interface {
	Authenticator
	Login(ctx context.Context, username, password string, code *string, meta auth.RequestMeta) (string, auth.Principal, error)
	Logout(ctx context.Context, p auth.Principal, meta auth.RequestMeta) error
	SessionMaxAge() time.Duration

	SetupMFA(ctx context.Context, p auth.Principal) (auth.MFASetup, error)
	ConfirmMFA(ctx context.Context, p auth.Principal, code string, meta auth.RequestMeta) error
	DisableMFA(ctx context.Context, p auth.Principal, password, code string, meta auth.RequestMeta) error
	ChangePassword(ctx context.Context, p auth.Principal, current, next string, meta auth.RequestMeta) error

	ListUsers(ctx context.Context) ([]sqlc.User, error)
	CreateUser(ctx context.Context, actor *uuid.UUID, nu auth.NewUser, via string, meta auth.RequestMeta) (sqlc.User, string, error)
	UpdateUser(ctx context.Context, actor, id uuid.UUID, upd auth.UserUpdate, meta auth.RequestMeta) (sqlc.User, error)
	SetDisabled(ctx context.Context, actor, id uuid.UUID, disabled bool, meta auth.RequestMeta) (sqlc.User, error)
	Unlock(ctx context.Context, actor, id uuid.UUID, meta auth.RequestMeta) (sqlc.User, error)
	ResetPassword(ctx context.Context, actor, id uuid.UUID, meta auth.RequestMeta) (string, error)
	ResetMFA(ctx context.Context, actor *uuid.UUID, id uuid.UUID, meta auth.RequestMeta) (sqlc.User, error)
}

// AuditReader reads the audit log (implemented by *audit.Reader).
type AuditReader interface {
	Search(ctx context.Context, f audit.Filter) ([]sqlc.SearchAuditEventsRow, error)
	Count(ctx context.Context, f audit.Filter) (int64, error)
}

// Login signs in and sets the session cookie.
func (s *Server) Login(ctx context.Context, req LoginRequestObject) (LoginResponseObject, error) {
	if req.Body == nil {
		return Login400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	meta := requestMeta(ctx)
	if !s.loginLimiter.Allow(meta.ClientIP, time.Now()) {
		return Login429JSONResponse{TooManyRequestsJSONResponse{Error: "too many requests"}}, nil
	}
	token, p, err := s.auth.Login(ctx, req.Body.Username, req.Body.Password, req.Body.Code, meta)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		return Login401JSONResponse{Error: InvalidCredentials}, nil
	case errors.Is(err, auth.ErrMFARequired):
		return Login401JSONResponse{Error: MfaRequired}, nil
	case errors.Is(err, auth.ErrBusy):
		return Login503JSONResponse{ServiceUnavailableJSONResponse{Error: "busy"}}, nil
	case err != nil:
		return nil, err
	}
	cookie := sessionCookie(token, s.auth.SessionMaxAge())
	return Login200JSONResponse{
		Body:    LoginResponse{User: s.currentUser(p)},
		Headers: Login200ResponseHeaders{SetCookie: &cookie},
	}, nil
}

// Logout deletes the session and expires the cookie.
func (s *Server) Logout(ctx context.Context, _ LogoutRequestObject) (LogoutResponseObject, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("logout without principal")
	}
	if err := s.auth.Logout(ctx, p, requestMeta(ctx)); err != nil {
		return nil, err
	}
	cookie := expiredSessionCookie()
	return Logout204Response{Headers: Logout204ResponseHeaders{SetCookie: &cookie}}, nil
}

// GetCurrentUser returns the signed-in user.
func (s *Server) GetCurrentUser(ctx context.Context, _ GetCurrentUserRequestObject) (GetCurrentUserResponseObject, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("current user without principal")
	}
	return GetCurrentUser200JSONResponse(s.currentUser(p)), nil
}

func (s *Server) currentUser(p auth.Principal) CurrentUser {
	restrictions := make([]SessionRestriction, 0, len(p.Restrictions))
	for _, r := range p.Restrictions {
		restrictions = append(restrictions, SessionRestriction(r))
	}
	var source *string
	if s.SourceURL != "" {
		source = &s.SourceURL
	}
	return CurrentUser{
		Id:           p.UserID,
		Username:     p.Username,
		DisplayName:  p.DisplayName,
		GlobalRole:   GlobalRole(p.Role),
		MfaEnabled:   p.MFAEnabled,
		Restrictions: restrictions,
		CsrfToken:    p.CSRFToken,
		SourceUrl:    source,
	}
}

// sessionCookie uses the __Host- prefix: Secure, Path=/ and no Domain, so it
// is bound to this exact origin (SEC-23).
func sessionCookie(token string, maxAge time.Duration) string {
	c := http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	return c.String()
}

func expiredSessionCookie() string {
	c := http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	return c.String()
}
