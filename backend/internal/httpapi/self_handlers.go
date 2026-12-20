package httpapi

import (
	"context"
	"errors"

	"github.com/jtravesi/whisker/backend/internal/auth"
)

// principal returns the authenticated user; the authorizer guarantees one
// on every non-public operation.
func principal(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return auth.Principal{}, errors.New("no principal on an authenticated route")
	}
	return p, nil
}

// SetupMfa starts TOTP enrollment.
func (s *Server) SetupMfa(ctx context.Context, _ SetupMfaRequestObject) (SetupMfaResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	setup, err := s.auth.SetupMFA(ctx, p)
	if errors.Is(err, auth.ErrMFAAlreadyEnabled) {
		return SetupMfa409JSONResponse{ConflictJSONResponse{Error: "mfa_already_enabled"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return SetupMfa200JSONResponse{Secret: setup.Secret, OtpauthUri: setup.OtpauthURI}, nil
}

// ConfirmMfa finishes TOTP enrollment.
func (s *Server) ConfirmMfa(ctx context.Context, req ConfirmMfaRequestObject) (ConfirmMfaResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return ConfirmMfa400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	err = s.auth.ConfirmMFA(ctx, p, req.Body.Code, requestMeta(ctx))
	switch {
	case errors.Is(err, auth.ErrInvalidCode), errors.Is(err, auth.ErrMFAAlreadyEnabled):
		return ConfirmMfa400JSONResponse{BadRequestJSONResponse{Error: "invalid_code"}}, nil
	case err != nil:
		return nil, err
	}
	return ConfirmMfa204Response{}, nil
}

// DisableMfa turns off the caller's MFA (not for admins).
func (s *Server) DisableMfa(ctx context.Context, req DisableMfaRequestObject) (DisableMfaResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return DisableMfa400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	err = s.auth.DisableMFA(ctx, p, req.Body.Password, req.Body.Code, requestMeta(ctx))
	switch {
	case errors.Is(err, auth.ErrAdminMFARequired):
		return DisableMfa403JSONResponse{ForbiddenJSONResponse{Error: "admin_mfa_required"}}, nil
	case errors.Is(err, auth.ErrInvalidCredentials), errors.Is(err, auth.ErrMFANotEnabled):
		return DisableMfa400JSONResponse{BadRequestJSONResponse{Error: "invalid_credentials"}}, nil
	case err != nil:
		return nil, err
	}
	return DisableMfa204Response{}, nil
}

// ChangePassword changes the caller's password.
func (s *Server) ChangePassword(ctx context.Context, req ChangePasswordRequestObject) (ChangePasswordResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return ChangePassword400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	err = s.auth.ChangePassword(ctx, p, req.Body.CurrentPassword, req.Body.NewPassword, requestMeta(ctx))
	if code := passwordErrorCode(err); code != "" {
		return ChangePassword400JSONResponse{BadRequestJSONResponse{Error: code}}, nil
	}
	if err != nil {
		return nil, err
	}
	return ChangePassword204Response{}, nil
}

func passwordErrorCode(err error) string {
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		return "invalid_credentials"
	case errors.Is(err, auth.ErrPasswordTooShort):
		return "too_short"
	case errors.Is(err, auth.ErrPasswordTooLong):
		return "too_long"
	case errors.Is(err, auth.ErrPasswordIsUsername):
		return "same_as_username"
	case errors.Is(err, auth.ErrSamePassword):
		return "same_as_current"
	}
	return ""
}
