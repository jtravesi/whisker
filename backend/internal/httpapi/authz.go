package httpapi

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

const (
	sessionCookieName = "__Host-whisker_session"
	csrfHeader        = "X-CSRF-Token"
	securityScheme    = "sessionCookie"
	scopeRestricted   = "restricted"
	scopeAdmin        = "admin"
	scopeProject      = "project:"
	// projectParam is the path parameter that names the project of a
	// project-scoped operation.
	projectParam = "projectId"
)

// policy is the authorization rule of one operation, taken from the
// security requirements in docs/api/openapi.yaml.
type policy struct {
	public     bool // security: []
	restricted bool // restricted sessions are admitted
	admin      bool // Admin global role required
	// projectRole is the minimum role in the {projectId} project; empty for
	// operations that are not project-scoped.
	projectRole projects.Role
}

// policiesFromSpec builds the rule table keyed by "METHOD /path". Anything
// unexpected in the spec is an error, so the api refuses to start instead of
// guessing (fail closed).
func policiesFromSpec(spec *openapi3.T) (map[string]policy, error) {
	out := map[string]policy{}
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			reqs := spec.Security
			if op.Security != nil {
				reqs = *op.Security
			}
			p, err := policyFor(reqs)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
			// Every operation on a project must check the caller's role in
			// it, and a project check needs a project to check (fail closed).
			hasParam := strings.Contains(path, "{"+projectParam+"}")
			switch {
			case hasParam && p.projectRole == "":
				return nil, fmt.Errorf("%s %s: path has {%s} but no project scope", method, path, projectParam)
			case !hasParam && p.projectRole != "":
				return nil, fmt.Errorf("%s %s: project scope without a {%s} path parameter", method, path, projectParam)
			}
			out[method+" "+path] = p
		}
	}
	return out, nil
}

func policyFor(reqs openapi3.SecurityRequirements) (policy, error) {
	if len(reqs) == 0 {
		return policy{public: true}, nil
	}
	if len(reqs) != 1 || len(reqs[0]) != 1 {
		return policy{}, errors.New("expected exactly one security requirement")
	}
	scopes, ok := reqs[0][securityScheme]
	if !ok {
		return policy{}, fmt.Errorf("unknown security scheme (want %s)", securityScheme)
	}
	var p policy
	for _, s := range scopes {
		switch s {
		case scopeRestricted:
			p.restricted = true
		case scopeAdmin:
			p.admin = true
		default:
			name, ok := strings.CutPrefix(s, scopeProject)
			role, valid := projects.ParseMemberRole(name)
			if !ok || !valid || p.projectRole != "" {
				return policy{}, fmt.Errorf("unknown scope %q", s)
			}
			p.projectRole = role
		}
	}
	if p.projectRole != "" && (p.admin || p.restricted) {
		return policy{}, errors.New("a project scope cannot be combined with other scopes")
	}
	return p, nil
}

// Authenticator resolves session tokens (implemented by *auth.Service).
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (auth.Principal, error)
}

// ProjectAccessResolver returns what a principal may do in a project
// (implemented by *projects.Service). It returns projects.ErrNotFound when
// the project does not exist or the principal may not see it.
type ProjectAccessResolver interface {
	Access(ctx context.Context, p auth.Principal, projectID uuid.UUID) (projects.Access, error)
}

type authorizer struct {
	policies map[string]policy
	authn    Authenticator
	projects ProjectAccessResolver
	trusted  []netip.Prefix
	logger   *slog.Logger
}

type metaKey struct{}

// requestMeta returns the audit metadata stored by the authorizer.
func requestMeta(ctx context.Context) auth.RequestMeta {
	m, _ := ctx.Value(metaKey{}).(auth.RequestMeta)
	return m
}

// middleware enforces, for every matched operation: origin checks on unsafe
// methods, a valid session unless the operation is public, restricted-session
// and role rules, the CSRF token (SEC-24, SEC-30), and the caller's role in
// the project of project-scoped operations (SEC-31). Operations missing
// from the table are denied.
func (a *authorizer) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		pattern := chi.RouteContext(ctx).RoutePattern()
		pol, ok := a.policies[r.Method+" "+pattern]
		if !ok {
			a.logger.ErrorContext(ctx, "no authorization policy for route; denying",
				"request_id", chimw.GetReqID(ctx), "method", r.Method, "route", pattern)
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}

		ctx = context.WithValue(ctx, metaKey{}, auth.RequestMeta{
			RequestID: chimw.GetReqID(ctx),
			ClientIP:  clientIP(r, a.trusted),
		})

		unsafe := !isSafeMethod(r.Method)
		if unsafe && !sameOrigin(r) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if pol.public {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		var token string
		if c, err := r.Cookie(sessionCookieName); err == nil {
			token = c.Value
		}
		p, err := a.authn.Authenticate(ctx, token)
		if errors.Is(err, auth.ErrNoSession) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			a.logger.ErrorContext(ctx, "authenticate session", "request_id", chimw.GetReqID(ctx), "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		switch {
		case p.Restricted() && !pol.restricted:
			writeError(w, http.StatusForbidden, "restricted")
			return
		case pol.admin && !p.IsAdmin():
			writeError(w, http.StatusForbidden, "forbidden")
			return
		case unsafe && !validCSRF(r.Header.Get(csrfHeader), p.CSRFToken):
			writeError(w, http.StatusForbidden, "csrf")
			return
		}
		if pol.projectRole != "" && !a.allowProject(w, r, p, pol.projectRole) {
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(ctx, p)))
	})
}

// allowProject checks the caller's role in the {projectId} project. A project
// the caller cannot see answers 404, like one that does not exist, so IDs
// reveal nothing; a member whose role is too low gets 403. It writes the
// response and returns false when the request must stop.
func (a *authorizer) allowProject(w http.ResponseWriter, r *http.Request, p auth.Principal, min projects.Role) bool {
	ctx := r.Context()
	id, err := uuid.Parse(chi.URLParam(r, projectParam))
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return false
	}
	acc, err := a.projects.Access(ctx, p, id)
	switch {
	case errors.Is(err, projects.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
		return false
	case err != nil:
		a.logger.ErrorContext(ctx, "resolve project access", "request_id", chimw.GetReqID(ctx), "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	case !acc.Allows(min):
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin rejects cross-site browser requests: Sec-Fetch-Site must be
// same-origin when present, and Origin, when present, must match Host.
// Requests without either header come from non-browser clients, which cannot
// carry a victim's cookies, so they are allowed (CSRF token still applies).
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func validCSRF(got, want string) bool {
	return got != "" && want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
