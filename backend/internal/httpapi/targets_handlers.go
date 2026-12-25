package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

// TargetService is the part of *targets.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type TargetService interface {
	List(ctx context.Context, p auth.Principal, projectID uuid.UUID) ([]targets.Target, error)
	Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (targets.Target, error)
	Add(ctx context.Context, p auth.Principal, projectID uuid.UUID, in targets.Input, meta auth.RequestMeta) (targets.Target, error)
	Update(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, version int32, in targets.Input, endAuthorisation bool, meta auth.RequestMeta) (targets.Target, error)
	Delete(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) error
	Authorise(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, version int32, reference string, meta auth.RequestMeta) (targets.Target, error)
	Authorisations(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) ([]targets.Authorisation, error)
	RequestAddresses(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) (targets.Target, error)
	// For admins only.
	PrivateAddresses(ctx context.Context, p auth.Principal, target *uuid.UUID, offset int32) (targets.PrivateAddresses, error)
	Approve(ctx context.Context, p auth.Principal, id uuid.UUID, meta auth.RequestMeta) (targets.PrivateAddress, error)
	Refuse(ctx context.Context, p auth.Principal, id uuid.UUID, reason string, meta auth.RequestMeta) (targets.PrivateAddress, error)
	Revoke(ctx context.Context, p auth.Principal, id uuid.UUID, meta auth.RequestMeta) (targets.PrivateAddress, error)
}

// targetErrorResponse is the error response of every target operation, like
// projectErrorResponse.
type targetErrorResponse struct {
	status int
	body   TargetError
}

func (e targetErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(e.body)
}

func (e targetErrorResponse) VisitListTargetsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitGetTargetResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitAddTargetResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitUpdateTargetResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitDeleteTargetResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitAuthoriseTargetResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitListTargetAuthorisationsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitRequestTargetAddressesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitListPrivateAddressesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitApprovePrivateAddressResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitRefusePrivateAddressResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e targetErrorResponse) VisitRevokePrivateAddressResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

// targetError maps a domain error to its response. Unknown errors return
// false and become a generic 500 (SEC-53).
func targetError(err error) (targetErrorResponse, bool) {
	var invalid *targets.InvalidError
	if errors.As(err, &invalid) {
		fields := make([]TargetFieldError, 0, len(invalid.Fields))
		for _, f := range invalid.Fields {
			fields = append(fields, TargetFieldError{
				Field: TargetFieldErrorField(f.Field), Index: f.Index, Reason: TargetFieldErrorReason(f.Reason),
			})
		}
		return targetErrorResponse{http.StatusBadRequest, TargetError{Error: "invalid_target", Fields: &fields}}, true
	}
	var widened *targets.WidenedError
	if errors.As(err, &widened) {
		changes := toScopeChanges(widened.Changes)
		return targetErrorResponse{http.StatusConflict, TargetError{Error: "scope_widened", Widened: &changes}}, true
	}
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{targets.ErrNotFound, http.StatusNotFound, "not found"},
		{targets.ErrNameTaken, http.StatusConflict, "name_taken"},
		{targets.ErrLimit, http.StatusConflict, "target_limit"},
		{targets.ErrChanged, http.StatusConflict, "target_changed"},
		{targets.ErrInUse, http.StatusConflict, "target_in_use"},
		{targets.ErrNothingToRequest, http.StatusConflict, "nothing_to_request"},
		{targets.ErrAddressNotFound, http.StatusNotFound, "not found"},
		{targets.ErrAddressChanged, http.StatusConflict, "address_changed"},
		{targets.ErrInvalidReason, http.StatusBadRequest, "invalid request"},
		{gateway.ErrUnavailable, http.StatusServiceUnavailable, "resolver_unavailable"},
	} {
		if errors.Is(err, c.err) {
			return targetErrorResponse{c.status, TargetError{Error: c.code}}, true
		}
	}
	if r, ok := projectError(err); ok {
		return targetErrorResponse{r.status, TargetError{Error: r.code}}, true
	}
	return targetErrorResponse{}, false
}

var badTargetRequest = targetErrorResponse{http.StatusBadRequest, TargetError{Error: "invalid request"}}

func toTargetHosts(hosts []scope.Host) []TargetHost {
	out := make([]TargetHost, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, TargetHost{Host: h.Name, Port: h.Port})
	}
	return out
}

func toTargetScope(s scope.Scope) TargetScope {
	// Never null, whatever was stored.
	return TargetScope{
		Hosts: toTargetHosts(s.Hosts), SignInHosts: toTargetHosts(s.SignIn), AllowedPaths: append([]string{}, s.Allowed...), ExcludedPaths: append([]string{}, s.Excluded...),
	}
}

func toScopeChanges(changes []scope.Change) []TargetScopeChange {
	out := make([]TargetScopeChange, 0, len(changes))
	for _, c := range changes {
		sc := TargetScopeChange{Kind: TargetScopeChangeKind(c.Kind)}
		if c.Host != nil {
			sc.Host = &TargetHost{Host: c.Host.Name, Port: c.Host.Port}
		}
		if c.Path != "" {
			sc.Path = &c.Path
		}
		out = append(out, sc)
	}
	return out
}

func toTargetAuthorisation(a targets.Authorisation) TargetAuthorisation {
	out := TargetAuthorisation{
		Id: a.ID, Reference: a.Reference, RecordedAt: a.RecordedAt,
		RecordedBy: UserRef{Id: a.RecordedBy.ID, Username: a.RecordedBy.Username},
		Scope:      toTargetScope(a.Scope),
	}
	if e := a.End; e != nil {
		out.End = &TargetAuthorisationEnd{
			By: UserRef{Id: e.By.ID, Username: e.By.Username}, At: e.At, Widened: toScopeChanges(e.Widened),
		}
	}
	return out
}

func toHostStates(hosts []scope.Host, checks []targets.HostCheck) []TargetHostState {
	out := make([]TargetHostState, 0, len(hosts))
	for i, h := range hosts {
		st := TargetHostState{Host: h.Name, Port: h.Port, ThisComputer: scope.ThisComputer(h.Name), Status: TargetHostStateStatusUnchecked}
		if i < len(checks) {
			c := checks[i]
			st.Status = TargetHostStateStatus(c.Status)
			if c.Approval != "" {
				a := TargetHostStateApproval(c.Approval)
				st.Approval = &a
			}
			if c.Reason != "" {
				st.RefusalReason = &c.Reason
			}
		}
		out = append(out, st)
	}
	return out
}

func toTarget(t targets.Target) Target {
	out := Target{
		Id: t.ID, Name: t.Name, StartUrl: t.StartURL,
		Hosts: toHostStates(t.Scope.Hosts, t.Checks), SignInHosts: toHostStates(t.Scope.SignIn, t.SignInChecks),
		AllowedPaths: t.Scope.Allowed, ExcludedPaths: t.Scope.Excluded,
		MaxRequestsPerSecond: t.MaxRequestsPerSec, AcceptInvalidCertificates: t.AcceptInvalidCerts,
		Version: t.Version, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
		CreatedBy:          UserRef{Id: t.CreatedBy.ID, Username: t.CreatedBy.Username},
		AuthorisationState: NotRecorded,
	}
	if t.Authorisation != nil {
		a := toTargetAuthorisation(*t.Authorisation)
		out.Authorisation, out.AuthorisationState = &a, ScopeChanged
		if t.Authorised() {
			out.AuthorisationState = Authorised
		}
	}
	if l := t.LastScan; l != nil {
		out.LastScan = &TargetLastScan{CreatedAt: l.CreatedAt, Id: l.ID, Number: int64(l.Number)}
	}
	return out
}

func targetInput(name, startURL string, hosts, signIn []TargetHost, allowed, excluded []string, speed int, acceptInvalid bool) targets.Input {
	in := targets.Input{
		Name: name, StartURL: startURL, MaxRequestsPerSec: speed, AcceptInvalidCerts: acceptInvalid,
		Scope: scope.Scope{Allowed: allowed, Excluded: excluded},
	}
	for _, h := range hosts {
		in.Scope.Hosts = append(in.Scope.Hosts, scope.Host{Name: h.Host, Port: h.Port})
	}
	for _, h := range signIn {
		in.Scope.SignIn = append(in.Scope.SignIn, scope.Host{Name: h.Host, Port: h.Port})
	}
	return in
}

// ListTargets returns the project's targets.
func (s *Server) ListTargets(ctx context.Context, req ListTargetsRequestObject) (ListTargetsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ts, err := s.targets.List(ctx, p, req.ProjectId)
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(ts))
	for _, t := range ts {
		out = append(out, toTarget(t))
	}
	return ListTargets200JSONResponse{Targets: out}, nil
}

// GetTarget returns one target.
func (s *Server) GetTarget(ctx context.Context, req GetTargetRequestObject) (GetTargetResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.targets.Get(ctx, p, req.ProjectId, req.TargetId)
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetTarget200JSONResponse(toTarget(t)), nil
}

// AddTarget adds a target to an active project.
func (s *Server) AddTarget(ctx context.Context, req AddTargetRequestObject) (AddTargetResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil {
		return badTargetRequest, nil
	}
	in := targetInput(b.Name, b.StartUrl, b.Hosts, b.SignInHosts, b.AllowedPaths, b.ExcludedPaths, b.MaxRequestsPerSecond, b.AcceptInvalidCertificates)
	t, err := s.targets.Add(ctx, p, req.ProjectId, in, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return AddTarget201JSONResponse(toTarget(t)), nil
}

// UpdateTarget edits a target of an active project.
func (s *Server) UpdateTarget(ctx context.Context, req UpdateTargetRequestObject) (UpdateTargetResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil {
		return badTargetRequest, nil
	}
	in := targetInput(b.Name, b.StartUrl, b.Hosts, b.SignInHosts, b.AllowedPaths, b.ExcludedPaths, b.MaxRequestsPerSecond, b.AcceptInvalidCertificates)
	end := b.EndAuthorisation != nil && *b.EndAuthorisation
	t, err := s.targets.Update(ctx, p, req.ProjectId, req.TargetId, b.Version, in, end, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateTarget200JSONResponse(toTarget(t)), nil
}

// DeleteTarget deletes a target of an active project.
func (s *Server) DeleteTarget(ctx context.Context, req DeleteTargetRequestObject) (DeleteTargetResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.targets.Delete(ctx, p, req.ProjectId, req.TargetId, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return DeleteTarget204Response{}, nil
}

// AuthoriseTarget records that testing a target is authorised.
func (s *Server) AuthoriseTarget(ctx context.Context, req AuthoriseTargetRequestObject) (AuthoriseTargetResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return badTargetRequest, nil
	}
	reference := ""
	if req.Body.Reference != nil {
		reference = *req.Body.Reference
	}
	t, err := s.targets.Authorise(ctx, p, req.ProjectId, req.TargetId, req.Body.Version, reference, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return AuthoriseTarget201JSONResponse(toTarget(t)), nil
}

// ListTargetAuthorisations returns a target's authorisations.
func (s *Server) ListTargetAuthorisations(ctx context.Context, req ListTargetAuthorisationsRequestObject) (ListTargetAuthorisationsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	as, err := s.targets.Authorisations(ctx, p, req.ProjectId, req.TargetId)
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]TargetAuthorisation, 0, len(as))
	for _, a := range as {
		out = append(out, toTargetAuthorisation(a))
	}
	return ListTargetAuthorisations200JSONResponse{Authorisations: out}, nil
}

// RequestTargetAddresses asks again for refused or revoked addresses.
func (s *Server) RequestTargetAddresses(ctx context.Context, req RequestTargetAddressesRequestObject) (RequestTargetAddressesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.targets.RequestAddresses(ctx, p, req.ProjectId, req.TargetId, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return RequestTargetAddresses200JSONResponse(toTarget(t)), nil
}

func toPrivateAddress(a targets.PrivateAddress) PrivateAddress {
	out := PrivateAddress{
		Id: a.ID, Project: ProjectRef{Id: a.ProjectID, Name: a.ProjectName}, Target: TargetRef{Id: a.TargetID, Name: a.TargetName},
		Host: a.Host.Name, Port: a.Host.Port, SignIn: a.SignIn, Address: a.Address.String(), ThisComputer: a.ThisComputer(), Status: PrivateAddressStatus(a.Status),
		RequestedBy: UserRef{Id: a.RequestedBy.ID, Username: a.RequestedBy.Username}, RequestedAt: a.RequestedAt, DecidedAt: a.DecidedAt,
	}
	if a.DecidedBy != nil {
		out.DecidedBy = &UserRef{Id: a.DecidedBy.ID, Username: a.DecidedBy.Username}
	}
	if a.Reason != "" {
		out.RefusalReason = &a.Reason
	}
	return out
}

// ListPrivateAddresses returns what waits for an admin and what is approved.
func (s *Server) ListPrivateAddresses(ctx context.Context, req ListPrivateAddressesRequestObject) (ListPrivateAddressesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var offset int32
	if o := req.Params.Offset; o != nil {
		offset = int32(*o) //nolint:gosec // bounded by the spec (100000)
	}
	l, err := s.targets.PrivateAddresses(ctx, p, req.Params.TargetId, offset)
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	all := func(as []targets.PrivateAddress) []PrivateAddress {
		out := make([]PrivateAddress, 0, len(as))
		for _, a := range as {
			out = append(out, toPrivateAddress(a))
		}
		return out
	}
	return ListPrivateAddresses200JSONResponse{
		Pending: all(l.Pending), PendingTotal: l.PendingTotal, Approved: all(l.Approved), ApprovedTotal: l.ApprovedTotal,
	}, nil
}

// ApprovePrivateAddress approves a private address.
func (s *Server) ApprovePrivateAddress(ctx context.Context, req ApprovePrivateAddressRequestObject) (ApprovePrivateAddressResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.targets.Approve(ctx, p, req.AddressId, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return ApprovePrivateAddress200JSONResponse{PrivateAddressResponseJSONResponse(toPrivateAddress(a))}, nil
}

// RefusePrivateAddress refuses a private address.
func (s *Server) RefusePrivateAddress(ctx context.Context, req RefusePrivateAddressRequestObject) (RefusePrivateAddressResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason := ""
	if req.Body != nil && req.Body.Reason != nil {
		reason = *req.Body.Reason
	}
	a, err := s.targets.Refuse(ctx, p, req.AddressId, reason, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return RefusePrivateAddress200JSONResponse{PrivateAddressResponseJSONResponse(toPrivateAddress(a))}, nil
}

// RevokePrivateAddress takes back an approval.
func (s *Server) RevokePrivateAddress(ctx context.Context, req RevokePrivateAddressRequestObject) (RevokePrivateAddressResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.targets.Revoke(ctx, p, req.AddressId, requestMeta(ctx))
	if r, ok := targetError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return RevokePrivateAddress200JSONResponse{PrivateAddressResponseJSONResponse(toPrivateAddress(a))}, nil
}
