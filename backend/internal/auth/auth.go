// Package auth implements F-001: local accounts, password hashing, sign-in
// with progressive lockout, server-side sessions and the first admin
// bootstrap. Every security-relevant change is written to the audit log in
// the same transaction.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"regexp"

	"github.com/google/uuid"
)

// Role is the global role of a user (F-001). Project roles come with F-002.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleUser }

// Restriction limits a session to completing one step (plus logout).
type Restriction string

const (
	RestrictionMFAEnrollment  Restriction = "mfa_enrollment"
	RestrictionPasswordChange Restriction = "password_change"
)

var (
	// ErrInvalidCredentials is the single error for every failed sign-in
	// cause: unknown user, wrong password or code, disabled or locked (SEC-22).
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrMFARequired means the password was correct and a TOTP code is needed.
	ErrMFARequired = errors.New("mfa code required")
	// ErrNoSession means the token is unknown, expired or its user is disabled.
	ErrNoSession = errors.New("no valid session")
	// ErrInvalidUsername is returned for usernames outside the allowed format.
	ErrInvalidUsername = errors.New("username must be 3-64 characters: lowercase letters, digits, dot, dash or underscore")
	// ErrUsernameTaken is returned when the username already exists.
	ErrUsernameTaken = errors.New("username already exists")
	// ErrInvalidRole is returned for an unknown global role.
	ErrInvalidRole = errors.New("role must be admin or user")
)

var usernameRE = regexp.MustCompile(`^[a-z0-9._-]{3,64}$`)

// ValidateUsername checks the username format (same rule as the database).
func ValidateUsername(username string) error {
	if !usernameRE.MatchString(username) {
		return ErrInvalidUsername
	}
	return nil
}

// Principal is the authenticated user of a request.
type Principal struct {
	UserID       uuid.UUID
	Username     string
	DisplayName  string
	Role         Role
	MFAEnabled   bool
	Restrictions []Restriction
	CSRFToken    string
	sessionHash  []byte
}

// IsAdmin reports whether the principal has the Admin global role.
func (p Principal) IsAdmin() bool { return p.Role == RoleAdmin }

// Restricted reports whether the session is limited to MFA enrollment or
// password change.
func (p Principal) Restricted() bool { return len(p.Restrictions) > 0 }

type principalKey struct{}

// WithPrincipal stores the principal in the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the principal stored by WithPrincipal.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// RequestMeta is the request information recorded in the audit log.
type RequestMeta struct {
	RequestID string
	ClientIP  *netip.Addr
}

// newToken returns 256 random bits, URL-safe encoded.
func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is what the database stores instead of the session token.
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func restrictionsFor(role Role, mfaEnabled, mustChangePassword bool) []Restriction {
	r := []Restriction{}
	if mustChangePassword {
		r = append(r, RestrictionPasswordChange)
	}
	if role == RoleAdmin && !mfaEnabled {
		r = append(r, RestrictionMFAEnrollment)
	}
	return r
}
