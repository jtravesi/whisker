package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// toUser maps an account to the API shape. Password hashes and MFA
// secrets never leave the backend (SEC-41).
func toUser(u sqlc.User, now time.Time) User {
	out := User{
		Id:          u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		GlobalRole:  GlobalRole(u.GlobalRole),
		MfaEnabled:  u.MfaEnabled,
		Status:      UserStatus(auth.StatusOf(u, now)),
		LastLoginAt: u.LastLoginAt,
		CreatedAt:   u.CreatedAt,
	}
	if out.Status == UserStatus(auth.StatusLocked) {
		out.LockedUntil = u.LockedUntil
	}
	return out
}

// adminConflict maps domain errors shared by the admin actions. ok is false
// when err is not one of them.
func adminConflict(err error) (code string, status int, ok bool) {
	switch {
	case errors.Is(err, auth.ErrUserNotFound):
		return "not found", 404, true
	case errors.Is(err, auth.ErrSelfLockout):
		return "self_lockout", 409, true
	case errors.Is(err, auth.ErrLastMFAAdmin):
		return "last_mfa_admin", 409, true
	}
	return "", 0, false
}

// ListUsers returns every account.
func (s *Server) ListUsers(ctx context.Context, _ ListUsersRequestObject) (ListUsersResponseObject, error) {
	users, err := s.auth.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]User, 0, len(users))
	for _, u := range users {
		out = append(out, toUser(u, now))
	}
	return ListUsers200JSONResponse{Users: out}, nil
}

// CreateUser creates an account and returns its temporary password once.
func (s *Server) CreateUser(ctx context.Context, req CreateUserRequestObject) (CreateUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return CreateUser400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	nu := auth.NewUser{Username: req.Body.Username, Role: auth.Role(req.Body.GlobalRole)}
	if req.Body.DisplayName != nil {
		nu.DisplayName = *req.Body.DisplayName
	}
	u, temp, err := s.auth.CreateUser(ctx, &p.UserID, nu, "", requestMeta(ctx))
	switch {
	case errors.Is(err, auth.ErrUsernameTaken):
		return CreateUser409JSONResponse{ConflictJSONResponse{Error: "username_taken"}}, nil
	case errors.Is(err, auth.ErrInvalidUsername), errors.Is(err, auth.ErrInvalidRole):
		return CreateUser400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	case err != nil:
		return nil, err
	}
	return CreateUser201JSONResponse{User: toUser(u, time.Now()), TemporaryPassword: temp}, nil
}

// UpdateUser changes display name or role.
func (s *Server) UpdateUser(ctx context.Context, req UpdateUserRequestObject) (UpdateUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return UpdateUser400JSONResponse{BadRequestJSONResponse{Error: "invalid request"}}, nil
	}
	upd := auth.UserUpdate{DisplayName: req.Body.DisplayName}
	if req.Body.GlobalRole != nil {
		r := auth.Role(*req.Body.GlobalRole)
		upd.Role = &r
	}
	u, err := s.auth.UpdateUser(ctx, p.UserID, req.Id, upd, requestMeta(ctx))
	if code, status, ok := adminConflict(err); ok {
		if status == 404 {
			return UpdateUser404JSONResponse{NotFoundJSONResponse{Error: code}}, nil
		}
		return UpdateUser409JSONResponse{ConflictJSONResponse{Error: code}}, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateUser200JSONResponse{UserResponseJSONResponse(toUser(u, time.Now()))}, nil
}

// DisableUser disables an account.
func (s *Server) DisableUser(ctx context.Context, req DisableUserRequestObject) (DisableUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.auth.SetDisabled(ctx, p.UserID, req.Id, true, requestMeta(ctx))
	if code, status, ok := adminConflict(err); ok {
		if status == 404 {
			return DisableUser404JSONResponse{NotFoundJSONResponse{Error: code}}, nil
		}
		return DisableUser409JSONResponse{ConflictJSONResponse{Error: code}}, nil
	}
	if err != nil {
		return nil, err
	}
	return DisableUser200JSONResponse{UserResponseJSONResponse(toUser(u, time.Now()))}, nil
}

// EnableUser enables an account.
func (s *Server) EnableUser(ctx context.Context, req EnableUserRequestObject) (EnableUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.auth.SetDisabled(ctx, p.UserID, req.Id, false, requestMeta(ctx))
	if errors.Is(err, auth.ErrUserNotFound) {
		return EnableUser404JSONResponse{NotFoundJSONResponse{Error: "not found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return EnableUser200JSONResponse{UserResponseJSONResponse(toUser(u, time.Now()))}, nil
}

// UnlockUser clears a lockout.
func (s *Server) UnlockUser(ctx context.Context, req UnlockUserRequestObject) (UnlockUserResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.auth.Unlock(ctx, p.UserID, req.Id, requestMeta(ctx))
	if errors.Is(err, auth.ErrUserNotFound) {
		return UnlockUser404JSONResponse{NotFoundJSONResponse{Error: "not found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return UnlockUser200JSONResponse{UserResponseJSONResponse(toUser(u, time.Now()))}, nil
}

// ResetUserPassword sets a temporary password.
func (s *Server) ResetUserPassword(ctx context.Context, req ResetUserPasswordRequestObject) (ResetUserPasswordResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	temp, err := s.auth.ResetPassword(ctx, p.UserID, req.Id, requestMeta(ctx))
	if errors.Is(err, auth.ErrUserNotFound) {
		return ResetUserPassword404JSONResponse{NotFoundJSONResponse{Error: "not found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return ResetUserPassword200JSONResponse{TemporaryPassword: temp}, nil
}

// ResetUserMfa removes a user's authenticator.
func (s *Server) ResetUserMfa(ctx context.Context, req ResetUserMfaRequestObject) (ResetUserMfaResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.auth.ResetMFA(ctx, &p.UserID, req.Id, requestMeta(ctx))
	if code, status, ok := adminConflict(err); ok {
		if status == 404 {
			return ResetUserMfa404JSONResponse{NotFoundJSONResponse{Error: code}}, nil
		}
		return ResetUserMfa409JSONResponse{ConflictJSONResponse{Error: code}}, nil
	}
	if err != nil {
		return nil, err
	}
	return ResetUserMfa200JSONResponse{UserResponseJSONResponse(toUser(u, time.Now()))}, nil
}

// ListAuditEvents returns a page of the audit log.
func (s *Server) ListAuditEvents(ctx context.Context, req ListAuditEventsRequestObject) (ListAuditEventsResponseObject, error) {
	prm := req.Params
	f := audit.Filter{UserID: prm.UserId, From: prm.From, To: prm.To}
	if prm.Action != nil {
		f.Action = *prm.Action
	}
	if prm.Limit != nil {
		f.Limit = *prm.Limit
	}
	if prm.BeforeId != nil {
		f.BeforeID = *prm.BeforeId
	}
	if f.Limit == 0 {
		f.Limit = 50
	}
	rows, err := s.audit.Search(ctx, f)
	if err != nil {
		return nil, err
	}
	total, err := s.audit.Count(ctx, f)
	if err != nil {
		return nil, err
	}
	events := make([]AuditEvent, 0, len(rows))
	for _, r := range rows {
		events = append(events, toAuditEvent(r))
	}
	out := ListAuditEvents200JSONResponse{Events: events, Total: total}
	if len(rows) == f.Limit {
		last := rows[len(rows)-1].ID
		out.NextBeforeId = &last
	}
	return out, nil
}

func toAuditEvent(r sqlc.SearchAuditEventsRow) AuditEvent {
	e := AuditEvent{
		Id: r.ID, At: r.At, Action: r.Action, Outcome: AuditEventOutcome(r.Outcome),
		Reason: r.Reason, Details: map[string]any{},
	}
	if r.ActorUserID != nil && r.ActorUsername != nil {
		e.Actor = &UserRef{Id: *r.ActorUserID, Username: *r.ActorUsername}
	}
	if r.TargetUserID != nil && r.TargetUsername != nil {
		e.Target = &UserRef{Id: *r.TargetUserID, Username: *r.TargetUsername}
	}
	if r.ClientIp != nil {
		ip := r.ClientIp.String()
		e.ClientIp = &ip
	}
	_ = json.Unmarshal(r.Details, &e.Details) // written by audit.Record as a JSON object
	if r.ProjectID != nil {
		// The current name, or the name recorded with the event when the
		// project has been deleted.
		name, _ := e.Details["project_name"].(string)
		if r.ProjectName != nil {
			name = *r.ProjectName
		}
		e.Project = &ProjectRef{Id: *r.ProjectID, Name: name}
	}
	return e
}
