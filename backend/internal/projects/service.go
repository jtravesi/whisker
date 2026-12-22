package projects

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// Service implements projects and members.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService returns a projects service backed by pool.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now}
}

func (s *Service) inTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(sqlc.New(tx))
	})
}

func accessFrom(p auth.Principal, id uuid.UUID, name string, archivedAt *time.Time, memberRole *string) Access {
	a := Access{ProjectID: id, Name: name, Admin: p.IsAdmin(), Archived: archivedAt != nil, Role: RoleAdmin}
	if memberRole != nil {
		a.Role = Role(*memberRole)
	}
	return a
}

// Access returns what p may do in the project. ErrNotFound when the project
// does not exist or p is neither a member nor an admin.
func (s *Service) Access(ctx context.Context, p auth.Principal, projectID uuid.UUID) (Access, error) {
	return access(ctx, sqlc.New(s.pool), p, projectID)
}

// CheckAccess is Access on q, for callers outside this package that query
// within their own transaction.
func CheckAccess(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) (Access, error) {
	return access(ctx, q, p, projectID)
}

func access(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) (Access, error) {
	row, err := q.GetProjectAccess(ctx, sqlc.GetProjectAccessParams{UserID: p.UserID, ProjectID: projectID, IsAdmin: p.IsAdmin()})
	if errors.Is(err, pgx.ErrNoRows) {
		return Access{}, ErrNotFound
	}
	if err != nil {
		return Access{}, err
	}
	return accessFrom(p, row.ID, row.Name, row.ArchivedAt, row.MemberRole), nil
}

// lockForChange locks the project row for the transaction and checks again,
// inside it, that p is a manager or an admin (the HTTP layer checked before,
// but a role may have changed since).
func lockForChange(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) (Access, error) {
	return LockFor(ctx, q, p, projectID, RoleManager)
}

// LockFor locks the project row for the rest of q's transaction and checks
// again, inside it, that p has at least the role min. Callers outside this
// package use it for changes that belong to a project (F-003 uploads).
func LockFor(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID, min Role) (Access, error) {
	row, err := q.GetProjectAccessForUpdate(ctx, sqlc.GetProjectAccessForUpdateParams{UserID: p.UserID, ProjectID: projectID, IsAdmin: p.IsAdmin()})
	if errors.Is(err, pgx.ErrNoRows) {
		return Access{}, ErrNotFound
	}
	if err != nil {
		return Access{}, err
	}
	a := accessFrom(p, row.ID, row.Name, row.ArchivedAt, row.MemberRole)
	if !a.Allows(min) {
		return Access{}, ErrForbidden
	}
	return a, nil
}

// AuditEvent builds an audit event by p about project a, with the
// project's name in its details.
func AuditEvent(p auth.Principal, a Access, action audit.Action, meta auth.RequestMeta, details map[string]any) audit.Event {
	return event(p, a, action, meta, details)
}

// event builds an audit event about project a.
func event(p auth.Principal, a Access, action audit.Action, meta auth.RequestMeta, details map[string]any) audit.Event {
	if details == nil {
		details = map[string]any{}
	}
	details["project_name"] = a.Name
	return audit.Event{
		Actor: &p.UserID, Action: action, Project: &a.ProjectID, Success: true,
		RequestID: meta.RequestID, ClientIP: meta.ClientIP, Details: details,
	}
}

// ListFilter selects projects; a nil Name means any.
type ListFilter struct {
	Status Status
	Name   *string
}

// List returns the projects p may see, sorted by name.
func (s *Service) List(ctx context.Context, p auth.Principal, f ListFilter) ([]View, error) {
	if f.Status == "" {
		f.Status = StatusActive
	}
	return list(ctx, sqlc.New(s.pool), p, f.Status, nil, f.Name)
}

func list(ctx context.Context, q *sqlc.Queries, p auth.Principal, status Status, id *uuid.UUID, name *string) ([]View, error) {
	switch status {
	case StatusActive, StatusArchived, StatusAll:
	default:
		return nil, ErrInvalidInput
	}
	rows, err := q.ListProjects(ctx, sqlc.ListProjectsParams{
		UserID: p.UserID, IsAdmin: p.IsAdmin(), Status: string(status), ProjectID: id, Name: name,
	})
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(rows))
	for _, r := range rows {
		v := View{
			ID: r.ID, Name: r.Name, Description: r.Description, ReportLanguage: r.ReportLanguage,
			CVSSVersion: r.CvssVersion, CreatedBy: r.CreatedBy, CreatedByUsername: r.CreatedByUsername,
			CreatedAt: r.CreatedAt, ArchivedAt: r.ArchivedAt, MemberCount: r.MemberCount, MyRole: RoleAdmin,
		}
		if r.MemberRole != nil {
			v.MyRole = Role(*r.MemberRole)
		}
		out = append(out, v)
	}
	if err := addScanSummaries(ctx, q, out); err != nil {
		return nil, err
	}
	return out, nil
}

// addScanSummaries fills LastScan and OpenFindings of views, which hold
// only projects the caller may see.
func addScanSummaries(ctx context.Context, q *sqlc.Queries, views []View) error {
	if len(views) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(views))
	byID := make(map[uuid.UUID]*View, len(views))
	for i := range views {
		ids[i] = views[i].ID
		byID[views[i].ID] = &views[i]
	}
	last, err := q.LatestProjectScans(ctx, ids)
	if err != nil {
		return err
	}
	for _, r := range last {
		byID[r.ProjectID].LastScan = &LastScan{
			ID: r.ID, Number: int64(r.Number), Mode: r.Mode, Status: r.Status, CreatedAt: r.CreatedAt,
		}
	}
	counts, err := q.LatestFinishedScanCounts(ctx, ids)
	if err != nil {
		return err
	}
	for _, r := range counts {
		byID[r.ProjectID].OpenFindings = &OpenFindings{
			ScanID: r.ScanID, ScanNumber: int64(r.ScanNumber),
			Critical: r.Critical, High: r.High, Medium: r.Medium, Low: r.Low,
		}
	}
	return nil
}

// Get returns one project, or ErrNotFound if p may not see it.
func (s *Service) Get(ctx context.Context, p auth.Principal, id uuid.UUID) (View, error) {
	return get(ctx, sqlc.New(s.pool), p, id)
}

func get(ctx context.Context, q *sqlc.Queries, p auth.Principal, id uuid.UUID) (View, error) {
	views, err := list(ctx, q, p, StatusAll, &id, nil)
	if err != nil {
		return View{}, err
	}
	if len(views) == 0 {
		return View{}, ErrNotFound
	}
	return views[0], nil
}

// Settings are the editable project fields; nil means unchanged (or the
// default, at creation).
type Settings struct {
	Name           *string
	Description    *string
	ReportLanguage *string
	CVSSVersion    *string
}

func (st *Settings) validate() error {
	if st.Name != nil {
		if err := ValidateName(*st.Name); err != nil {
			return err
		}
	}
	if st.Description != nil {
		d := strings.TrimSpace(*st.Description)
		if utf8.RuneCountInString(d) > MaxDescriptionLength {
			return ErrInvalidInput
		}
		st.Description = &d
	}
	if st.ReportLanguage != nil && *st.ReportLanguage != "en" && *st.ReportLanguage != "es" {
		return ErrInvalidInput
	}
	if st.CVSSVersion != nil && *st.CVSSVersion != "4.0" && *st.CVSSVersion != "3.1" {
		return ErrInvalidInput
	}
	return nil
}

func or(v *string, def string) string {
	if v == nil {
		return def
	}
	return *v
}

// Create creates a project. Its first Manager is p, or firstManager when p
// is an admin; only admins may choose another user (ErrForbidden).
func (s *Service) Create(ctx context.Context, p auth.Principal, st Settings, firstManager *uuid.UUID, meta auth.RequestMeta) (View, error) {
	if st.Name == nil {
		return View{}, ErrInvalidName
	}
	if err := st.validate(); err != nil {
		return View{}, err
	}
	manager := p.UserID
	if firstManager != nil {
		if !p.IsAdmin() {
			return View{}, ErrForbidden
		}
		manager = *firstManager
	}
	now := s.now()
	var out View
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		if manager != p.UserID {
			if err := activeUser(ctx, q, manager); err != nil {
				return err
			}
		}
		pr, err := q.CreateProject(ctx, sqlc.CreateProjectParams{
			Name: *st.Name, Description: or(st.Description, ""), ReportLanguage: or(st.ReportLanguage, "en"),
			CvssVersion: or(st.CVSSVersion, "4.0"), CreatedBy: p.UserID, Now: now,
		})
		if err != nil {
			return err
		}
		if err := q.AddProjectMember(ctx, sqlc.AddProjectMemberParams{
			ProjectID: pr.ID, UserID: manager, Role: string(RoleManager), Now: now, AddedBy: &p.UserID,
		}); err != nil {
			return err
		}
		a := Access{ProjectID: pr.ID, Name: pr.Name}
		if err := audit.Record(ctx, q, now, event(p, a, audit.ActionProjectCreated, meta, nil)); err != nil {
			return err
		}
		ev := event(p, a, audit.ActionMemberAdded, meta, map[string]any{"role": string(RoleManager)})
		ev.Target = &manager
		if err := audit.Record(ctx, q, now, ev); err != nil {
			return err
		}
		out, err = get(ctx, q, p, pr.ID)
		return err
	})
	if isUniqueViolation(err) {
		return View{}, ErrNameTaken
	}
	if err != nil {
		return View{}, fmt.Errorf("create project: %w", err)
	}
	return out, nil
}

func activeUser(ctx context.Context, q *sqlc.Queries, id uuid.UUID) error {
	u, err := q.GetUserByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidUser
	}
	if err != nil {
		return err
	}
	if u.DisabledAt != nil {
		return ErrInvalidUser
	}
	return nil
}

// Update changes the settings of an active project (managers and admins).
func (s *Service) Update(ctx context.Context, p auth.Principal, id uuid.UUID, st Settings, meta auth.RequestMeta) (View, error) {
	if err := st.validate(); err != nil {
		return View{}, err
	}
	now := s.now()
	var out View
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := lockForChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		if a.Archived {
			return ErrArchived
		}
		cur, err := get(ctx, q, p, id)
		if err != nil {
			return err
		}
		next := sqlc.UpdateProjectParams{
			ID: id, Name: or(st.Name, cur.Name), Description: or(st.Description, cur.Description),
			ReportLanguage: or(st.ReportLanguage, cur.ReportLanguage), CvssVersion: or(st.CVSSVersion, cur.CVSSVersion), Now: now,
		}
		var changed []string
		for _, f := range []struct {
			name     string
			old, new string
		}{
			{"name", cur.Name, next.Name},
			{"description", cur.Description, next.Description},
			{"report_language", cur.ReportLanguage, next.ReportLanguage},
			{"cvss_version", cur.CVSSVersion, next.CvssVersion},
		} {
			if f.old != f.new {
				changed = append(changed, f.name)
			}
		}
		if len(changed) > 0 {
			if err := q.UpdateProject(ctx, next); err != nil {
				return err
			}
			details := map[string]any{"fields": changed}
			if next.Name != cur.Name {
				details["previous_name"] = cur.Name
			}
			a.Name = next.Name
			if err := audit.Record(ctx, q, now, event(p, a, audit.ActionProjectUpdated, meta, details)); err != nil {
				return err
			}
		}
		out, err = get(ctx, q, p, id)
		return err
	})
	if isUniqueViolation(err) {
		return View{}, ErrNameTaken
	}
	if err != nil {
		return View{}, err
	}
	return out, nil
}

// SetArchived archives (true) or restores (false) a project.
func (s *Service) SetArchived(ctx context.Context, p auth.Principal, id uuid.UUID, archived bool, meta auth.RequestMeta) (View, error) {
	now := s.now()
	var out View
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := lockForChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		action := audit.ActionProjectArchived
		var at *time.Time
		switch {
		case archived && a.Archived:
			return ErrArchived
		case !archived && !a.Archived:
			return ErrNotArchived
		case archived:
			at = &now
		default:
			action = audit.ActionProjectRestored
		}
		if err := q.SetProjectArchived(ctx, sqlc.SetProjectArchivedParams{ID: id, ArchivedAt: at, Now: now}); err != nil {
			return err
		}
		if err := audit.Record(ctx, q, now, event(p, a, action, meta, nil)); err != nil {
			return err
		}
		out, err = get(ctx, q, p, id)
		return err
	})
	if err != nil {
		return View{}, err
	}
	return out, nil
}

// Delete permanently removes an archived project and everything in it.
// confirmName must equal the project name. Audit entries are kept.
func (s *Service) Delete(ctx context.Context, p auth.Principal, id uuid.UUID, confirmName string, meta auth.RequestMeta) error {
	now := s.now()
	return s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := lockForChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		if !a.Archived {
			return ErrNotArchived
		}
		if confirmName != a.Name {
			return ErrConfirmMismatch
		}
		if _, err := q.DeleteProject(ctx, id); err != nil {
			return err
		}
		return audit.Record(ctx, q, now, event(p, a, audit.ActionProjectDeleted, meta, nil))
	})
}

// Members lists the members of a project p may see.
func (s *Service) Members(ctx context.Context, p auth.Principal, id uuid.UUID) ([]Member, error) {
	q := sqlc.New(s.pool)
	if _, err := access(ctx, q, p, id); err != nil {
		return nil, err
	}
	return members(ctx, q, id, nil)
}

func members(ctx context.Context, q *sqlc.Queries, projectID uuid.UUID, userID *uuid.UUID) ([]Member, error) {
	rows, err := q.ListProjectMembers(ctx, sqlc.ListProjectMembersParams{ProjectID: projectID, UserID: userID})
	if err != nil {
		return nil, err
	}
	out := make([]Member, 0, len(rows))
	for _, r := range rows {
		out = append(out, Member{
			UserID: r.UserID, Username: r.Username, DisplayName: r.DisplayName,
			Disabled: r.DisabledAt != nil, Role: Role(r.Role), AddedAt: r.AddedAt,
		})
	}
	return out, nil
}

func member(ctx context.Context, q *sqlc.Queries, projectID, userID uuid.UUID) (Member, error) {
	ms, err := members(ctx, q, projectID, &userID)
	if err != nil {
		return Member{}, err
	}
	if len(ms) == 0 {
		return Member{}, ErrMemberNotFound
	}
	return ms[0], nil
}

// memberChange locks an active project for a member change by p.
func memberChange(ctx context.Context, q *sqlc.Queries, p auth.Principal, id uuid.UUID) (Access, error) {
	a, err := lockForChange(ctx, q, p, id)
	if err != nil {
		return Access{}, err
	}
	if a.Archived {
		return Access{}, ErrArchived
	}
	return a, nil
}

// AddMember adds an active user to an active project.
func (s *Service) AddMember(ctx context.Context, p auth.Principal, id, userID uuid.UUID, role Role, meta auth.RequestMeta) (Member, error) {
	if _, ok := ParseMemberRole(string(role)); !ok {
		return Member{}, ErrInvalidInput
	}
	now := s.now()
	var out Member
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := memberChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		if err := activeUser(ctx, q, userID); err != nil {
			return err
		}
		if _, err := q.GetProjectMemberRole(ctx, sqlc.GetProjectMemberRoleParams{ProjectID: id, UserID: userID}); err == nil {
			return ErrAlreadyMember
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := q.AddProjectMember(ctx, sqlc.AddProjectMemberParams{
			ProjectID: id, UserID: userID, Role: string(role), Now: now, AddedBy: &p.UserID,
		}); err != nil {
			return err
		}
		ev := event(p, a, audit.ActionMemberAdded, meta, map[string]any{"role": string(role)})
		ev.Target = &userID
		if err := audit.Record(ctx, q, now, ev); err != nil {
			return err
		}
		out, err = member(ctx, q, id, userID)
		return err
	})
	if isUniqueViolation(err) {
		return Member{}, ErrAlreadyMember
	}
	if err != nil {
		return Member{}, err
	}
	return out, nil
}

// currentRole returns userID's role, or ErrMemberNotFound.
func currentRole(ctx context.Context, q *sqlc.Queries, projectID, userID uuid.UUID) (Role, error) {
	r, err := q.GetProjectMemberRole(ctx, sqlc.GetProjectMemberRoleParams{ProjectID: projectID, UserID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrMemberNotFound
	}
	if err != nil {
		return "", err
	}
	return Role(r), nil
}

// keepsAManager fails with ErrLastManager when the member being changed is
// the only manager. The project row is locked, so concurrent changes are
// serialised.
func keepsAManager(ctx context.Context, q *sqlc.Queries, projectID uuid.UUID, current Role) error {
	if current != RoleManager {
		return nil
	}
	n, err := q.CountProjectManagers(ctx, projectID)
	if err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastManager
	}
	return nil
}

// ChangeMemberRole gives a member another role. The last manager keeps it.
func (s *Service) ChangeMemberRole(ctx context.Context, p auth.Principal, id, userID uuid.UUID, role Role, meta auth.RequestMeta) (Member, error) {
	if _, ok := ParseMemberRole(string(role)); !ok {
		return Member{}, ErrInvalidInput
	}
	now := s.now()
	var out Member
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := memberChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		cur, err := currentRole(ctx, q, id, userID)
		if err != nil {
			return err
		}
		if cur != role {
			if role != RoleManager {
				if err := keepsAManager(ctx, q, id, cur); err != nil {
					return err
				}
			}
			if err := q.UpdateProjectMemberRole(ctx, sqlc.UpdateProjectMemberRoleParams{ProjectID: id, UserID: userID, Role: string(role)}); err != nil {
				return err
			}
			ev := event(p, a, audit.ActionMemberRoleChanged, meta, map[string]any{"from": string(cur), "to": string(role)})
			ev.Target = &userID
			if err := audit.Record(ctx, q, now, ev); err != nil {
				return err
			}
		}
		out, err = member(ctx, q, id, userID)
		return err
	})
	if err != nil {
		return Member{}, err
	}
	return out, nil
}

// RemoveMember removes a member. The last manager cannot be removed.
func (s *Service) RemoveMember(ctx context.Context, p auth.Principal, id, userID uuid.UUID, meta auth.RequestMeta) error {
	now := s.now()
	return s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := memberChange(ctx, q, p, id)
		if err != nil {
			return err
		}
		cur, err := currentRole(ctx, q, id, userID)
		if err != nil {
			return err
		}
		if err := keepsAManager(ctx, q, id, cur); err != nil {
			return err
		}
		if err := q.DeleteProjectMember(ctx, sqlc.DeleteProjectMemberParams{ProjectID: id, UserID: userID}); err != nil {
			return err
		}
		ev := event(p, a, audit.ActionMemberRemoved, meta, map[string]any{"role": string(cur)})
		ev.Target = &userID
		return audit.Record(ctx, q, now, ev)
	})
}

// Candidates searches active users who are not members of the project, by
// username or display name. It returns at most MaxCandidates users and how
// many match in total. Managers and admins only.
func (s *Service) Candidates(ctx context.Context, p auth.Principal, id uuid.UUID, text string) ([]Candidate, int64, error) {
	text = strings.TrimSpace(text)
	if n := utf8.RuneCountInString(text); n < MinQueryLength || n > MaxQueryLength {
		return nil, 0, ErrInvalidQuery
	}
	q := sqlc.New(s.pool)
	a, err := access(ctx, q, p, id)
	if err != nil {
		return nil, 0, err
	}
	if !a.Allows(RoleManager) {
		return nil, 0, ErrForbidden
	}
	pattern := "%" + escapeLike(text) + "%"
	rows, err := q.SearchMemberCandidates(ctx, sqlc.SearchMemberCandidatesParams{ProjectID: id, Pattern: pattern, MaxRows: MaxCandidates})
	if err != nil {
		return nil, 0, err
	}
	total, err := q.CountMemberCandidates(ctx, sqlc.CountMemberCandidatesParams{ProjectID: id, Pattern: pattern})
	if err != nil {
		return nil, 0, err
	}
	out := make([]Candidate, 0, len(rows))
	for _, r := range rows {
		out = append(out, Candidate{UserID: r.ID, Username: r.Username, DisplayName: r.DisplayName})
	}
	return out, total, nil
}

// escapeLike makes the user's text match literally in an ILIKE pattern with
// ESCAPE '\'.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
