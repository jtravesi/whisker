// Package targets implements the targets of F-002: the web applications a
// project's dynamic scans may test, each with its own scope, and the record
// of who authorised testing it (SEC-01, SEC-03). Access is that of the
// project, and every change is written to the audit log in the same
// transaction.
package targets

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Limits (same rules as the database).
const (
	MaxTargets         = 50
	MaxNameLength      = 64
	MaxReferenceLength = 200
	MaxRequestsPerSec  = 50
	// MaxAuthorisations bounds how many a list returns.
	MaxAuthorisations = 100
	// MaxPrivateAddresses bounds a page of each list of the admins' screen.
	MaxPrivateAddresses = 200
)

var (
	// ErrNotFound: no such target in this project.
	ErrNotFound = errors.New("target not found")
	// ErrNameTaken: another target of the project has that name.
	ErrNameTaken = errors.New("target name already exists")
	// ErrLimit: the project has MaxTargets already.
	ErrLimit = errors.New("too many targets")
	// ErrChanged: the target is not in the version the person saw.
	ErrChanged = errors.New("target has changed")
	// ErrInUse: a scan of the target is queued or running.
	ErrInUse = errors.New("target is used by a scan")
	// Why a target cannot be scanned (F-007). ErrNotChecked: a host was saved
	// before whisker looked hosts up.
	ErrNotAuthorised = errors.New("testing the target is not authorised")
	ErrNotChecked    = errors.New("a host of the target was never looked up")
	ErrNotApproved   = errors.New("a private address of the target is not approved")
	// ErrNothingToRequest: no address of the target was refused or revoked.
	ErrNothingToRequest = errors.New("no address to ask for again")
	// ErrAddressChanged: the private address is not in the status the
	// decision needs.
	ErrAddressChanged = errors.New("private address has changed")
	// ErrAddressNotFound: no such private address.
	ErrAddressNotFound = errors.New("private address not found")
	// ErrInvalidReason: the reason of a refusal is too long or not text.
	ErrInvalidReason = errors.New("invalid reason")
)

// Field names a field of the form.
type Field string

// Fields of a target and of an authorisation.
const (
	FieldName      Field = "name"
	FieldStartURL  Field = "start_url"
	FieldHosts     Field = "hosts"
	FieldSignIn    Field = "sign_in_hosts"
	FieldAllowed   Field = "allowed_paths"
	FieldExcluded  Field = "excluded_paths"
	FieldSpeed     Field = "max_requests_per_second"
	FieldReference Field = "reference"
)

// Reason says what is wrong with a field.
type Reason string

// Reasons.
const (
	ReasonInvalid    Reason = "invalid"
	ReasonDuplicate  Reason = "duplicate"
	ReasonOutOfRange Reason = "out_of_range"
	ReasonOutOfScope Reason = "out_of_scope"
	// ReasonAddress: the host has an address nobody can approve.
	ReasonAddress Reason = "address_not_allowed"
	// ReasonWhisker: this computer, and a port where whisker is published.
	ReasonWhisker Reason = "whisker_itself"
)

// FieldError is one thing wrong with what the person wrote.
type FieldError struct {
	Field Field
	// Index is the position in the fields that are lists.
	Index  *int
	Reason Reason
}

// InvalidError lists everything that is wrong, so that the form can show it
// at once.
type InvalidError struct{ Fields []FieldError }

func (e *InvalidError) Error() string { return fmt.Sprintf("invalid target: %d fields", len(e.Fields)) }

func (e *InvalidError) add(f Field, r Reason) {
	e.Fields = append(e.Fields, FieldError{Field: f, Reason: r})
}

func (e *InvalidError) addAt(f Field, i int, r Reason) {
	e.Fields = append(e.Fields, FieldError{Field: f, Index: &i, Reason: r})
}

// WidenedError refuses an edit that would end the authorisation without the
// person having accepted it.
type WidenedError struct{ Changes []scope.Change }

func (e *WidenedError) Error() string { return "the change widens the authorised scope" }

// Input is what a person writes about a target.
type Input struct {
	Name     string
	StartURL string
	// Scope is as written; normalise checks it.
	Scope              scope.Scope
	MaxRequestsPerSec  int
	AcceptInvalidCerts bool
}

// normalise returns the input as it is stored, or an *InvalidError.
func (in Input) normalise() (Input, error) {
	var bad InvalidError
	out := Input{MaxRequestsPerSec: in.MaxRequestsPerSec, AcceptInvalidCerts: in.AcceptInvalidCerts}

	out.Name = strings.TrimSpace(in.Name)
	switch n := utf8.RuneCountInString(out.Name); {
	case n < 1 || !printable(out.Name):
		bad.add(FieldName, ReasonInvalid)
	case n > MaxNameLength:
		bad.add(FieldName, ReasonOutOfRange)
	}
	if in.MaxRequestsPerSec < 1 || in.MaxRequestsPerSec > MaxRequestsPerSec {
		bad.add(FieldSpeed, ReasonOutOfRange)
	}

	parse := func(h scope.Host) (scope.Host, error) { return scope.ParseHost(h.Name, h.Port) }
	out.Scope.Hosts = list(&bad, FieldHosts, in.Scope.Hosts, scope.MaxHosts, parse)
	out.Scope.SignIn = list(&bad, FieldSignIn, in.Scope.SignIn, scope.MaxSignInHosts, parse)
	if len(in.Scope.SignIn) <= scope.MaxSignInHosts {
		for i, h := range in.Scope.SignIn {
			if p, err := parse(h); err == nil && slices.Contains(out.Scope.Hosts, p) {
				bad.addAt(FieldSignIn, i, ReasonDuplicate)
			}
		}
	}
	if len(in.Scope.Hosts) == 0 {
		bad.add(FieldHosts, ReasonOutOfRange)
	}
	out.Scope.Allowed = list(&bad, FieldAllowed, in.Scope.Allowed, scope.MaxPaths, scope.ParsePath)
	out.Scope.Excluded = list(&bad, FieldExcluded, in.Scope.Excluded, scope.MaxPaths, scope.ParsePath)

	start, err := scope.ParseURL(in.StartURL)
	switch {
	case err != nil:
		bad.add(FieldStartURL, ReasonInvalid)
	// With a wrong scope, whether the URL is inside it says nothing.
	case len(bad.Fields) == 0 && !out.Scope.Allows(start.Host, start.Path):
		bad.add(FieldStartURL, ReasonOutOfScope)
	}
	out.StartURL = start.Text
	if len(bad.Fields) > 0 {
		return Input{}, &bad
	}
	return out, nil
}

func list[T comparable](bad *InvalidError, f Field, in []T, limit int, parse func(T) (T, error)) []T {
	out := make([]T, 0, len(in))
	if len(in) > limit {
		bad.add(f, ReasonOutOfRange)
		return out
	}
	seen := make(map[T]bool, len(in))
	for i, v := range in {
		p, err := parse(v)
		switch {
		case err != nil:
			bad.addAt(f, i, ReasonInvalid)
		case seen[p]:
			bad.addAt(f, i, ReasonDuplicate)
		default:
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// User is a person named in a target.
type User struct {
	ID       uuid.UUID
	Username string
}

// Target is one target with its newest authorisation.
type Target struct {
	Input
	ID uuid.UUID
	// Version grows with every edit.
	Version   int32
	CreatedBy User
	CreatedAt time.Time
	UpdatedAt time.Time
	// Checks has what is known about each host of the scope, in its order,
	// and SignInChecks about each sign-in host.
	Checks       []HostCheck
	SignInChecks []HostCheck
	// Authorisation is the newest record, valid or not; nil when testing
	// the target was never authorised.
	Authorisation *Authorisation
	// LastScan is nil when it was never scanned.
	LastScan *Scan
}

// Scan is the newest scan of a target.
type Scan struct {
	ID        uuid.UUID
	Number    int32
	CreatedAt time.Time
}

// HostStatus is what the last check of a host found.
type HostStatus string

// Host statuses.
const (
	// HostUnchecked: saved before there were checks.
	HostUnchecked  HostStatus = "unchecked"
	HostUnresolved HostStatus = "unresolved"
	HostPublic     HostStatus = "public"
	HostPrivate    HostStatus = "private"
)

// Approval is the status of a private address.
type Approval string

// Approvals.
const (
	ApprovalPending  Approval = "pending"
	ApprovalApproved Approval = "approved"
	ApprovalRefused  Approval = "refused"
	ApprovalRevoked  Approval = "revoked"
)

// rank orders approvals by how far they are from approved.
func (a Approval) rank() int {
	switch a {
	case ApprovalApproved:
		return 1
	case ApprovalPending:
		return 2
	case ApprovalRevoked:
		return 3
	case ApprovalRefused:
		return 4
	}
	return 0
}

// HostCheck is what the people of a project may know about a host. It never
// has its private address: with it, whoever manages a project could map the
// internal network (SEC-02).
type HostCheck struct {
	Status HostStatus
	// Approval is set for private hosts. With several addresses, it is the
	// one furthest from approved.
	Approval Approval
	// Reason of a refusal.
	Reason string
}

// Authorised reports whether the current scope is authorised.
func (t Target) Authorised() bool { return t.Authorisation != nil && t.Authorisation.End == nil }

// Scannable says why a black box scan of the target cannot be launched, or
// nil. A host that did not resolve is not a reason: it is looked up again
// then. Neither is a sign-in host, which these scans do not use.
func (t Target) Scannable() error {
	if !t.Authorised() {
		return ErrNotAuthorised
	}
	return usable(t.Checks)
}

// SignInReady is Scannable for what signs in, which uses the sign-in hosts
// too.
func (t Target) SignInReady() error {
	if err := t.Scannable(); err != nil {
		return err
	}
	return usable(t.SignInChecks)
}

func usable(checks []HostCheck) error {
	for _, c := range checks {
		if c.Status == HostUnchecked {
			return ErrNotChecked
		}
		if c.Status == HostPrivate && c.Approval != ApprovalApproved {
			return ErrNotApproved
		}
	}
	return nil
}

// Authorisation is a person's statement that testing a scope is allowed.
type Authorisation struct {
	ID         uuid.UUID
	Scope      scope.Scope
	Reference  string
	RecordedBy User
	RecordedAt time.Time
	// End is set once the scope was widened.
	End *End
}

// End says how an authorisation stopped being valid.
type End struct {
	By      User
	At      time.Time
	Widened []scope.Change
}
