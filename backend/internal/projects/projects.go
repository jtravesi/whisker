// Package projects implements F-002: projects, their members and the
// per-project roles of F-001. Every query that reads a project for a caller
// filters by membership unless the caller is an admin (SEC-30, SEC-31), and
// every change is written to the audit log in the same transaction.
package projects

import (
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
)

// Role is a user's role in one project. RoleAdmin is only an effective
// role: an admin who is not a member.
type Role string

const (
	RoleViewer  Role = "viewer"
	RoleAnalyst Role = "analyst"
	RoleManager Role = "manager"
	RoleAdmin   Role = "admin"
)

// ParseMemberRole returns the member role named s (admin is not one).
func ParseMemberRole(s string) (Role, bool) {
	switch r := Role(s); r {
	case RoleViewer, RoleAnalyst, RoleManager:
		return r, true
	}
	return "", false
}

func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleAnalyst:
		return 2
	case RoleManager:
		return 3
	}
	return 0
}

// Access is what a caller may do in one project.
type Access struct {
	ProjectID uuid.UUID
	Name      string
	// Role is the caller's member role, or RoleAdmin for an admin who is
	// not a member.
	Role     Role
	Admin    bool
	Archived bool
}

// Allows reports whether the caller has at least the role min. Admins have
// every permission on every project (F-001).
func (a Access) Allows(min Role) bool {
	return a.Admin || (a.Role.rank() > 0 && a.Role.rank() >= min.rank())
}

var (
	// ErrNotFound: no such project, or the caller may not see it. Both
	// answer the same so project IDs reveal nothing (F-002).
	ErrNotFound = errors.New("project not found")
	// ErrForbidden: the caller's role in the project is too low.
	ErrForbidden = errors.New("not allowed in this project")
	// ErrInvalidName: the name is outside the allowed format.
	ErrInvalidName = errors.New("project name must be 3-64 characters: lowercase letters, digits or hyphens")
	// ErrInvalidInput: a field other than the name is out of range.
	ErrInvalidInput = errors.New("invalid project field")
	// ErrNameTaken: another project has that name.
	ErrNameTaken = errors.New("project name already exists")
	// ErrArchived: the project is archived, so it is read-only.
	ErrArchived = errors.New("project is archived")
	// ErrNotArchived: the action needs an archived project.
	ErrNotArchived = errors.New("project is not archived")
	// ErrConfirmMismatch: the deletion confirmation is not the project name.
	ErrConfirmMismatch = errors.New("confirmation does not match the project name")
	// ErrInvalidUser: the user does not exist or is disabled.
	ErrInvalidUser = errors.New("user does not exist or is disabled")
	// ErrAlreadyMember: the user is already a member of the project.
	ErrAlreadyMember = errors.New("user is already a member")
	// ErrMemberNotFound: the user is not a member of the project.
	ErrMemberNotFound = errors.New("member not found")
	// ErrLastManager: the change would leave the project without a Manager.
	ErrLastManager = errors.New("a project needs at least one manager")
	// ErrInvalidQuery: the member search text is too short or too long.
	ErrInvalidQuery = errors.New("search must have 2-64 characters")
)

// Field limits (same rules as the database).
const (
	MaxDescriptionLength = 500
	MinQueryLength       = 2
	MaxQueryLength       = 64
	MaxCandidates        = 10
)

var nameRE = regexp.MustCompile(`^[a-z0-9-]{3,64}$`)

// ValidateName checks the project name format.
func ValidateName(name string) error {
	if !nameRE.MatchString(name) {
		return ErrInvalidName
	}
	return nil
}

// Status filters the projects list.
type Status string

const (
	StatusActive   Status = "active"
	StatusArchived Status = "archived"
	StatusAll      Status = "all"
)

// View is a project as the caller sees it.
type View struct {
	ID                uuid.UUID
	Name              string
	Description       string
	ReportLanguage    string
	CVSSVersion       string
	CreatedBy         uuid.UUID
	CreatedByUsername string
	CreatedAt         time.Time
	ArchivedAt        *time.Time
	MemberCount       int64
	// MyRole is the caller's member role, or RoleAdmin.
	MyRole Role
	// LastScan is the newest scan, whatever its status; nil when none.
	LastScan *LastScan
	// OpenFindings counts the findings of the newest finished scan; nil
	// when no scan has finished.
	OpenFindings *OpenFindings
}

// LastScan is a project's newest scan.
type LastScan struct {
	ID        uuid.UUID
	Number    int64
	Mode      string
	Status    string
	CreatedAt time.Time
}

// OpenFindings are the findings of a project's newest finished scan (done,
// failed or cancelled) by rating, in the project's CVSS version. Findings
// rated None are not counted. Every finding is open until triage (0.2).
type OpenFindings struct {
	ScanID                      uuid.UUID
	ScanNumber                  int64
	Critical, High, Medium, Low int64
}

// Member is one member of a project.
type Member struct {
	UserID      uuid.UUID
	Username    string
	DisplayName string
	Disabled    bool
	Role        Role
	AddedAt     time.Time
}

// Candidate is a user who can be added to a project.
type Candidate struct {
	UserID      uuid.UUID
	Username    string
	DisplayName string
}
