package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// ProjectService is the part of *projects.Service the handlers use. Every
// method checks the caller's access again (the authorizer checked first).
type ProjectService interface {
	ProjectAccessResolver
	List(ctx context.Context, p auth.Principal, f projects.ListFilter) ([]projects.View, error)
	Get(ctx context.Context, p auth.Principal, id uuid.UUID) (projects.View, error)
	Create(ctx context.Context, p auth.Principal, st projects.Settings, firstManager *uuid.UUID, meta auth.RequestMeta) (projects.View, error)
	Update(ctx context.Context, p auth.Principal, id uuid.UUID, st projects.Settings, meta auth.RequestMeta) (projects.View, error)
	SetArchived(ctx context.Context, p auth.Principal, id uuid.UUID, archived bool, meta auth.RequestMeta) (projects.View, error)
	Delete(ctx context.Context, p auth.Principal, id uuid.UUID, confirmName string, meta auth.RequestMeta) error
	Members(ctx context.Context, p auth.Principal, id uuid.UUID) ([]projects.Member, error)
	AddMember(ctx context.Context, p auth.Principal, id, userID uuid.UUID, role projects.Role, meta auth.RequestMeta) (projects.Member, error)
	ChangeMemberRole(ctx context.Context, p auth.Principal, id, userID uuid.UUID, role projects.Role, meta auth.RequestMeta) (projects.Member, error)
	RemoveMember(ctx context.Context, p auth.Principal, id, userID uuid.UUID, meta auth.RequestMeta) error
	Candidates(ctx context.Context, p auth.Principal, id uuid.UUID, text string) ([]projects.Candidate, int64, error)
}

// projectErrorResponse is the error response of every project operation:
// one type implements all their response interfaces, so the domain errors
// are mapped in a single place (projectError).
type projectErrorResponse struct {
	status int
	code   string
}

func (e projectErrorResponse) visit(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	return json.NewEncoder(w).Encode(Error{Error: e.code})
}

func (e projectErrorResponse) VisitListProjectsResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitCreateProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitGetProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitUpdateProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitDeleteProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitArchiveProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitRestoreProjectResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitListProjectMembersResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitAddProjectMemberResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitUpdateProjectMemberResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitRemoveProjectMemberResponse(w http.ResponseWriter) error {
	return e.visit(w)
}
func (e projectErrorResponse) VisitSearchMemberCandidatesResponse(w http.ResponseWriter) error {
	return e.visit(w)
}

// projectError maps a domain error to its response. Unknown errors return
// false and become a generic 500 (SEC-53).
func projectError(err error) (projectErrorResponse, bool) {
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, http.StatusNotFound, "not found"},
		{projects.ErrMemberNotFound, http.StatusNotFound, "not found"},
		{projects.ErrForbidden, http.StatusForbidden, "forbidden"},
		{projects.ErrInvalidName, http.StatusBadRequest, "invalid request"},
		{projects.ErrInvalidInput, http.StatusBadRequest, "invalid request"},
		{projects.ErrInvalidQuery, http.StatusBadRequest, "invalid request"},
		{projects.ErrInvalidUser, http.StatusBadRequest, "invalid_user"},
		{projects.ErrConfirmMismatch, http.StatusBadRequest, "confirm_mismatch"},
		{projects.ErrNameTaken, http.StatusConflict, "name_taken"},
		{projects.ErrArchived, http.StatusConflict, "archived"},
		{projects.ErrNotArchived, http.StatusConflict, "not_archived"},
		{projects.ErrLastManager, http.StatusConflict, "last_manager"},
		{projects.ErrAlreadyMember, http.StatusConflict, "already_member"},
	}
	for _, c := range cases {
		if errors.Is(err, c.err) {
			return projectErrorResponse{status: c.status, code: c.code}, true
		}
	}
	return projectErrorResponse{}, false
}

var badProjectRequest = projectErrorResponse{status: http.StatusBadRequest, code: "invalid request"}

func toProject(v projects.View) Project {
	p := Project{
		Id: v.ID, Name: v.Name, Description: v.Description,
		ReportLanguage: ReportLanguage(v.ReportLanguage), CvssVersion: CvssVersion(v.CVSSVersion),
		CreatedAt: v.CreatedAt, CreatedBy: UserRef{Id: v.CreatedBy, Username: v.CreatedByUsername},
		ArchivedAt: v.ArchivedAt, MemberCount: v.MemberCount, MyRole: EffectiveProjectRole(v.MyRole),
	}
	if s := v.LastScan; s != nil {
		p.LastScan = &ProjectLastScan{
			Id: s.ID, Number: s.Number, Mode: ScanMode(s.Mode), Status: ScanStatus(s.Status), CreatedAt: s.CreatedAt,
		}
	}
	if o := v.OpenFindings; o != nil {
		p.OpenFindings = &ProjectOpenFindings{
			ScanId: o.ScanID, ScanNumber: o.ScanNumber,
			Critical: o.Critical, High: o.High, Medium: o.Medium, Low: o.Low,
		}
	}
	return p
}

func toMember(m projects.Member) ProjectMember {
	status := ProjectMemberStatusActive
	if m.Disabled {
		status = ProjectMemberStatusDisabled
	}
	return ProjectMember{
		User:    MemberUser{Id: m.UserID, Username: m.Username, DisplayName: m.DisplayName},
		Role:    ProjectRole(m.Role),
		Status:  status,
		AddedAt: m.AddedAt,
	}
}

func optString[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

// ListProjects returns the projects visible to the caller.
func (s *Server) ListProjects(ctx context.Context, req ListProjectsRequestObject) (ListProjectsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	f := projects.ListFilter{Status: projects.StatusActive, Name: optString(req.Params.Name)}
	if req.Params.Status != nil {
		f.Status = projects.Status(*req.Params.Status)
	}
	views, err := s.projects.List(ctx, p, f)
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Project, 0, len(views))
	for _, v := range views {
		out = append(out, toProject(v))
	}
	return ListProjects200JSONResponse{Projects: out}, nil
}

// CreateProject creates a project with the caller (or, for admins, the
// chosen user) as its first Manager.
func (s *Server) CreateProject(ctx context.Context, req CreateProjectRequestObject) (CreateProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return badProjectRequest, nil
	}
	b := req.Body
	st := projects.Settings{
		Name: optString(&b.Name), Description: b.Description,
		ReportLanguage: optString(b.ReportLanguage), CVSSVersion: optString(b.CvssVersion),
	}
	v, err := s.projects.Create(ctx, p, st, b.FirstManagerId, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return CreateProject201JSONResponse{ProjectResponseJSONResponse(toProject(v))}, nil
}

// GetProject returns one project.
func (s *Server) GetProject(ctx context.Context, req GetProjectRequestObject) (GetProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.projects.Get(ctx, p, req.ProjectId)
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return GetProject200JSONResponse{ProjectResponseJSONResponse(toProject(v))}, nil
}

// UpdateProject changes the settings of an active project.
func (s *Server) UpdateProject(ctx context.Context, req UpdateProjectRequestObject) (UpdateProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return badProjectRequest, nil
	}
	b := req.Body
	st := projects.Settings{
		Name: optString(b.Name), Description: b.Description,
		ReportLanguage: optString(b.ReportLanguage), CVSSVersion: optString(b.CvssVersion),
	}
	v, err := s.projects.Update(ctx, p, req.ProjectId, st, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateProject200JSONResponse{ProjectResponseJSONResponse(toProject(v))}, nil
}

// DeleteProject permanently deletes an archived project.
func (s *Server) DeleteProject(ctx context.Context, req DeleteProjectRequestObject) (DeleteProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.projects.Delete(ctx, p, req.ProjectId, req.Params.ConfirmName, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return DeleteProject204Response{}, nil
}

// ArchiveProject makes a project read-only.
func (s *Server) ArchiveProject(ctx context.Context, req ArchiveProjectRequestObject) (ArchiveProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.projects.SetArchived(ctx, p, req.ProjectId, true, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return ArchiveProject200JSONResponse{ProjectResponseJSONResponse(toProject(v))}, nil
}

// RestoreProject makes an archived project active again.
func (s *Server) RestoreProject(ctx context.Context, req RestoreProjectRequestObject) (RestoreProjectResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.projects.SetArchived(ctx, p, req.ProjectId, false, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return RestoreProject200JSONResponse{ProjectResponseJSONResponse(toProject(v))}, nil
}

// ListProjectMembers lists the members of a project.
func (s *Server) ListProjectMembers(ctx context.Context, req ListProjectMembersRequestObject) (ListProjectMembersResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ms, err := s.projects.Members(ctx, p, req.ProjectId)
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]ProjectMember, 0, len(ms))
	for _, m := range ms {
		out = append(out, toMember(m))
	}
	return ListProjectMembers200JSONResponse{Members: out}, nil
}

// AddProjectMember adds an active user to a project.
func (s *Server) AddProjectMember(ctx context.Context, req AddProjectMemberRequestObject) (AddProjectMemberResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return badProjectRequest, nil
	}
	m, err := s.projects.AddMember(ctx, p, req.ProjectId, req.Body.UserId, projects.Role(req.Body.Role), requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return AddProjectMember201JSONResponse{ProjectMemberResponseJSONResponse(toMember(m))}, nil
}

// UpdateProjectMember changes a member's role.
func (s *Server) UpdateProjectMember(ctx context.Context, req UpdateProjectMemberRequestObject) (UpdateProjectMemberResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return badProjectRequest, nil
	}
	m, err := s.projects.ChangeMemberRole(ctx, p, req.ProjectId, req.UserId, projects.Role(req.Body.Role), requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return UpdateProjectMember200JSONResponse{ProjectMemberResponseJSONResponse(toMember(m))}, nil
}

// RemoveProjectMember removes a member from a project.
func (s *Server) RemoveProjectMember(ctx context.Context, req RemoveProjectMemberRequestObject) (RemoveProjectMemberResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.projects.RemoveMember(ctx, p, req.ProjectId, req.UserId, requestMeta(ctx))
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return RemoveProjectMember204Response{}, nil
}

// SearchMemberCandidates finds active users to add to a project.
func (s *Server) SearchMemberCandidates(ctx context.Context, req SearchMemberCandidatesRequestObject) (SearchMemberCandidatesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	cs, total, err := s.projects.Candidates(ctx, p, req.ProjectId, req.Params.Q)
	if r, ok := projectError(err); ok {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]MemberUser, 0, len(cs))
	for _, c := range cs {
		out = append(out, MemberUser{Id: c.UserID, Username: c.Username, DisplayName: c.DisplayName})
	}
	return SearchMemberCandidates200JSONResponse{Users: out, Total: total}, nil
}
