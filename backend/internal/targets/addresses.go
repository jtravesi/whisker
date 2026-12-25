package targets

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Resolver looks up the addresses of hosts (*gateway.Client).
type Resolver interface {
	Resolve(ctx context.Context, hosts []string) (gateway.Answer, error)
}

// lookup is what a check found about a host.
type lookup struct {
	resolved bool
	private  []netip.Addr
}

// mayManage checks access before looking up names, so that only who can
// save a target makes whisker ask for them. change checks it again.
func (s *Service) mayManage(ctx context.Context, p auth.Principal, projectID uuid.UUID) error {
	a, err := projects.CheckAccess(ctx, sqlc.New(s.pool), p, projectID)
	switch {
	case err != nil:
		return err
	case !a.Allows(projects.RoleManager):
		return projects.ErrForbidden
	case a.Archived:
		return projects.ErrArchived
	}
	return nil
}

// lookUp finds the addresses of the hosts. A host with one that nobody can
// approve makes the target invalid.
func (s *Service) lookUp(ctx context.Context, sc scope.Scope) (map[string]lookup, error) {
	hosts := slices.Concat(sc.Hosts, sc.SignIn)
	names := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if !seen[h.Name] {
			seen[h.Name] = true
			names = append(names, h.Name)
		}
	}
	ans, err := s.resolver.Resolve(ctx, names)
	if err != nil {
		return nil, err
	}
	out := make(map[string]lookup, len(names))
	never := map[string]bool{}
	for _, n := range names {
		if scope.ThisComputer(n) {
			// Private, although its address is a loopback one: scans go to
			// the computer, not to it.
			out[n] = lookup{resolved: true, private: []netip.Addr{scope.ThisComputerAddress}}
			continue
		}
		l := lookup{resolved: len(ans.Addresses[n]) > 0, private: []netip.Addr{}}
		for _, a := range ans.Addresses[n] {
			switch scope.Classify(a, ans.Networks) {
			case scope.Public:
			case scope.Private:
				l.private = append(l.private, a)
			default:
				never[n] = true
			}
		}
		out[n] = l
	}
	var bad InvalidError
	for i, h := range hosts {
		f := FieldHosts
		if i >= len(sc.Hosts) {
			f, i = FieldSignIn, i-len(sc.Hosts)
		}
		switch {
		case scope.ThisComputer(h.Name):
			if slices.Contains(ans.Ports, uint16(h.Port)) { //nolint:gosec // G115: bounded by normalise
				bad.addAt(f, i, ReasonWhisker)
			}
		case never[h.Name]:
			bad.addAt(f, i, ReasonAddress)
		}
	}
	if len(bad.Fields) > 0 {
		return nil, &bad
	}
	return out, nil
}

func addressEvent(p auth.Principal, a projects.Access, action audit.Action, meta auth.RequestMeta, id uuid.UUID, name, host string, port int32, addr netip.Addr) audit.Event {
	return event(p, a, action, meta, id, name, map[string]any{"host": host, "port": port, "address": addr.String()})
}

// putHosts stores the hosts of a target with what was found about them, and
// asks for the private addresses nobody has asked for yet.
func putHosts(ctx context.Context, q *sqlc.Queries, p auth.Principal, a projects.Access, id uuid.UUID, in Input, found map[string]lookup, now time.Time, meta auth.RequestMeta) error {
	for i, h := range slices.Concat(in.Scope.Hosts, in.Scope.SignIn) {
		l, port := found[h.Name], int32(h.Port) //nolint:gosec // G115: bounded by normalise
		if err := q.PutTargetHost(ctx, sqlc.PutTargetHostParams{
			TargetID: id, Host: h.Name, Port: port, SignIn: i >= len(in.Scope.Hosts), Position: int32(i), Now: now, Resolved: l.resolved, //nolint:gosec // G115: bounded by normalise
		}); err != nil {
			return err
		}
		if !l.resolved {
			// Its requests and approvals wait until it resolves again.
			continue
		}
		if err := q.MarkTargetAddresses(ctx, sqlc.MarkTargetAddressesParams{TargetID: id, Host: h.Name, Port: port, Addresses: l.private}); err != nil {
			return err
		}
		if err := q.DropStaleAddressRequests(ctx, sqlc.DropStaleAddressRequestsParams{TargetID: id, Host: h.Name, Port: port}); err != nil {
			return err
		}
		asked, err := q.RequestNewAddresses(ctx, sqlc.RequestNewAddressesParams{
			TargetID: id, Host: h.Name, Port: port, Addresses: l.private, RequestedBy: p.UserID, Now: now,
		})
		if err != nil {
			return err
		}
		for _, addr := range asked {
			if err := audit.Record(ctx, q, now, addressEvent(p, a, audit.ActionPrivateAddressRequested, meta, id, in.Name, h.Name, port, addr)); err != nil {
				return err
			}
		}
	}
	return nil
}

// RequestAddresses asks again for the addresses of a target that an admin
// refused or revoked.
func (s *Service) RequestAddresses(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, meta auth.RequestMeta) (Target, error) {
	var out Target
	err := s.change(ctx, p, projectID, func(q *sqlc.Queries, a projects.Access) error {
		t, err := get(ctx, q, projectID, id)
		if err != nil {
			return err
		}
		now := s.now()
		rows, err := q.RequestAddressesAgain(ctx, sqlc.RequestAddressesAgainParams{TargetID: id, RequestedBy: p.UserID, Now: now})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNothingToRequest
		}
		for _, r := range rows {
			if err := audit.Record(ctx, q, now, addressEvent(p, a, audit.ActionPrivateAddressRequested, meta, id, t.Name, r.Host, r.Port, r.Address)); err != nil {
				return err
			}
		}
		out, err = get(ctx, q, projectID, id)
		return err
	})
	if err != nil {
		return Target{}, err
	}
	return out, nil
}

// PrivateAddress is a private address of a target, as admins see it.
type PrivateAddress struct {
	ID          uuid.UUID
	ProjectID   uuid.UUID
	ProjectName string
	TargetID    uuid.UUID
	TargetName  string
	Host        scope.Host
	// SignIn: scans use the host only to sign in.
	SignIn      bool
	Address     netip.Addr
	Status      Approval
	RequestedBy User
	RequestedAt time.Time
	// DecidedBy and DecidedAt are set once an admin decided.
	DecidedBy *User
	DecidedAt *time.Time
	Reason    string
}

// ThisComputer says that the address stands for the computer where whisker
// runs.
func (a PrivateAddress) ThisComputer() bool { return a.Address == scope.ThisComputerAddress }

// PrivateAddresses are the two lists of the admins' screen.
type PrivateAddresses struct {
	Pending, Approved           []PrivateAddress
	PendingTotal, ApprovedTotal int64
}

func privateAddress(r sqlc.GetPrivateAddressRow) PrivateAddress {
	a := r.TargetAddress
	out := PrivateAddress{
		ID: a.ID, ProjectID: r.ProjectID, ProjectName: r.ProjectName, TargetID: a.TargetID, TargetName: r.TargetName,
		Host: scope.Host{Name: a.Host, Port: int(a.Port)}, SignIn: r.SignIn, Address: a.Address, Status: Approval(a.Status),
		RequestedBy: User{ID: a.RequestedBy, Username: r.RequestedByUsername}, RequestedAt: a.RequestedAt,
		DecidedAt: a.DecidedAt, Reason: a.Reason,
	}
	if a.DecidedBy != nil && r.DecidedByUsername != nil {
		out.DecidedBy = &User{ID: *a.DecidedBy, Username: *r.DecidedByUsername}
	}
	return out
}

// PrivateAddresses returns what waits for an admin and what is approved, in
// every project, or only for one target. The offset applies to both lists.
func (s *Service) PrivateAddresses(ctx context.Context, p auth.Principal, target *uuid.UUID, offset int32) (PrivateAddresses, error) {
	if !p.IsAdmin() {
		return PrivateAddresses{}, projects.ErrForbidden
	}
	var out PrivateAddresses
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		n, err := q.CountPrivateAddresses(ctx, target)
		if err != nil {
			return err
		}
		out.PendingTotal, out.ApprovedTotal = n.Pending, n.Approved
		for st, list := range map[Approval]*[]PrivateAddress{ApprovalPending: &out.Pending, ApprovalApproved: &out.Approved} {
			rows, err := q.ListPrivateAddresses(ctx, sqlc.ListPrivateAddressesParams{Status: string(st), TargetID: target, Lim: MaxPrivateAddresses, Off: offset})
			if err != nil {
				return err
			}
			for _, r := range rows {
				*list = append(*list, privateAddress(sqlc.GetPrivateAddressRow(r)))
			}
		}
		return nil
	})
	return out, err
}

// Approve lets the scans of the target reach a private address.
func (s *Service) Approve(ctx context.Context, p auth.Principal, id uuid.UUID, meta auth.RequestMeta) (PrivateAddress, error) {
	return s.decide(ctx, p, id, ApprovalPending, ApprovalApproved, "", audit.ActionPrivateAddressApproved, meta)
}

// Refuse answers no to a request. The people of the project see the reason.
func (s *Service) Refuse(ctx context.Context, p auth.Principal, id uuid.UUID, reason string, meta auth.RequestMeta) (PrivateAddress, error) {
	reason = strings.TrimSpace(reason)
	if !printable(reason) || utf8.RuneCountInString(reason) > MaxReferenceLength {
		return PrivateAddress{}, ErrInvalidReason
	}
	return s.decide(ctx, p, id, ApprovalPending, ApprovalRefused, reason, audit.ActionPrivateAddressRefused, meta)
}

// Revoke takes back an approval, in archived projects too, and cancels the
// scans of the target that use the host.
func (s *Service) Revoke(ctx context.Context, p auth.Principal, id uuid.UUID, meta auth.RequestMeta) (PrivateAddress, error) {
	return s.decide(ctx, p, id, ApprovalApproved, ApprovalRevoked, "", audit.ActionPrivateAddressRevoked, meta)
}

func (s *Service) decide(ctx context.Context, p auth.Principal, id uuid.UUID, from, to Approval, reason string, action audit.Action, meta auth.RequestMeta) (PrivateAddress, error) {
	if !p.IsAdmin() {
		return PrivateAddress{}, projects.ErrForbidden
	}
	var out PrivateAddress
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		read := func() (PrivateAddress, error) {
			r, err := q.GetPrivateAddress(ctx, id)
			if errors.Is(err, pgx.ErrNoRows) {
				return PrivateAddress{}, ErrAddressNotFound
			}
			return privateAddress(r), err
		}
		cur, err := read()
		if err != nil {
			return err
		}
		a, err := projects.LockFor(ctx, q, p, cur.ProjectID, projects.RoleManager)
		if errors.Is(err, projects.ErrNotFound) {
			return ErrAddressNotFound // deleted meanwhile
		}
		if err != nil {
			return err
		}
		// Again, now that nothing else can change it.
		if cur, err = read(); err != nil {
			return err
		}
		if a.Archived && to != ApprovalRevoked {
			return projects.ErrArchived
		}
		if cur.Status != from {
			return ErrAddressChanged
		}
		now := s.now()
		if err := q.DecidePrivateAddress(ctx, sqlc.DecidePrivateAddressParams{
			ID: id, Status: string(to), Reason: reason, DecidedBy: &p.UserID, Now: now,
		}); err != nil {
			return err
		}
		if err := audit.Record(ctx, q, now, addressEvent(p, a, action, meta, cur.TargetID, cur.TargetName, cur.Host.Name,
			int32(cur.Host.Port), cur.Address)); err != nil { //nolint:gosec // G115: a stored port
			return err
		}
		if to == ApprovalRevoked {
			// Black box scans do not use a sign-in host, except those that
			// started when it was an allowed one. Gray box ones do.
			var only *scope.Host
			if cur.SignIn {
				only = &cur.Host
			}
			if err := cancelScans(ctx, q, p, a, cur.TargetID, only, now, meta); err != nil {
				return err
			}
			if _, err := DropLoginTests(ctx, q, p, a, LoginTests{Target: cur.TargetID, OnlyActive: true}, now, meta); err != nil {
				return err
			}
		}
		out, err = read()
		return err
	})
	if err != nil {
		return PrivateAddress{}, err
	}
	return out, nil
}

// cancelScans cancels the queued and running scans of a target, or only those
// that use one host. The worker notices, and ends their access.
func cancelScans(ctx context.Context, q *sqlc.Queries, p auth.Principal, a projects.Access, target uuid.UUID, only *scope.Host, now time.Time, meta auth.RequestMeta) error {
	params := sqlc.CancelTargetScansParams{TargetID: target, CancelledBy: &p.UserID, Now: now}
	if only != nil {
		port := int32(only.Port) //nolint:gosec // G115: a stored port
		params.OnlyHost, params.OnlyPort = &only.Name, &port
	}
	rows, err := q.CancelTargetScans(ctx, params)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := q.CancelScanJobs(ctx, sqlc.CancelScanJobsParams{ScanID: r.ID, Now: now}); err != nil {
			return err
		}
		if err := audit.Record(ctx, q, now, projects.AuditEvent(p, a, audit.ActionScanCancelled, meta, map[string]any{
			"scan_id": r.ID.String(), "number": r.Number,
		})); err != nil {
			return err
		}
	}
	return nil
}

// Found is what a scan or a login test found out about a host of its target:
// it has private addresses that nobody approved.
type Found struct {
	ProjectID, TargetID uuid.UUID
	// ScanID or LoginTestID is what found it.
	ScanID, LoginTestID uuid.UUID
	// LaunchedBy launched it.
	LaunchedBy uuid.UUID
	Host       scope.Host
	Addresses  []netip.Addr
}

// AskForFound asks the admins for the addresses that a scan found and nobody
// has asked for yet, on behalf of who launched it. It returns how many.
func AskForFound(ctx context.Context, pool *pgxpool.Pool, f Found, now time.Time) (int, error) {
	asked := 0
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		project, err := q.LockProject(ctx, f.ProjectID)
		if err != nil {
			return err
		}
		t, err := get(ctx, q, f.ProjectID, f.TargetID)
		if err != nil {
			return err
		}
		port := int32(f.Host.Port) //nolint:gosec // G115: a stored port
		rows, err := q.RequestScanAddresses(ctx, sqlc.RequestScanAddressesParams{
			TargetID: f.TargetID, Host: f.Host.Name, Port: port, Addresses: f.Addresses, RequestedBy: f.LaunchedBy, Now: now,
		})
		if err != nil {
			return err
		}
		// One that was refused shows again as what stops the scans.
		if err := q.MarkScanAddresses(ctx, sqlc.MarkScanAddressesParams{TargetID: f.TargetID, Host: f.Host.Name, Port: port, Addresses: f.Addresses}); err != nil {
			return err
		}
		if err := q.MarkScanHostResolved(ctx, sqlc.MarkScanHostResolvedParams{TargetID: f.TargetID, Host: f.Host.Name, Port: port, Now: now}); err != nil {
			return err
		}
		for _, addr := range rows {
			by, id := "scan_id", f.ScanID
			if f.LoginTestID != uuid.Nil {
				by, id = "login_test_id", f.LoginTestID
			}
			// Without an actor: no person did it.
			if err := audit.Record(ctx, q, now, audit.Event{
				Action: audit.ActionPrivateAddressRequested, Project: &f.ProjectID, Success: true,
				Details: map[string]any{
					"project_name": project, "target_id": f.TargetID.String(), "target_name": t.Name, by: id.String(),
					"host": f.Host.Name, "port": f.Host.Port, "address": addr.String(),
				},
			}); err != nil {
				return err
			}
		}
		asked = len(rows)
		return nil
	})
	return asked, err
}
