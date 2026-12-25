package targets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

// fakeDNS resolves the names it was given; any other is public.
type fakeDNS struct {
	names map[string][]string
	err   error
	calls int
}

func (f *fakeDNS) Resolve(_ context.Context, hosts []string) (gateway.Answer, error) {
	f.calls++
	ans := gateway.Answer{Addresses: map[string][]netip.Addr{}, Networks: []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")}, Ports: []uint16{8090}}
	for _, h := range hosts {
		addrs, ok := f.names[h]
		if !ok {
			addrs = []string{"1.1.1.1"}
		}
		ans.Addresses[h] = []netip.Addr{}
		for _, a := range addrs {
			ans.Addresses[h] = append(ans.Addresses[h], netip.MustParseAddr(a))
		}
	}
	return ans, f.err
}

const portal = "portal.internal.example.com"

func portalInput(addrs ...string) (Input, *fakeDNS) {
	in := input()
	in.Name, in.StartURL = "portal", "http://"+portal+":8080/"
	in.Scope.Hosts = []scope.Host{{Name: portal, Port: 8080}}
	return in, &fakeDNS{names: map[string][]string{portal: addrs}}
}

func (f *fixture) save(t *testing.T, tg Target) Target {
	t.Helper()
	out, err := f.svc.Update(f.ctx, f.manager, f.project, tg.ID, tg.Version, tg.Input, true, meta)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func checks(tg Target) string { return checkText(tg.Checks) }

func checkText(checks []HostCheck) string {
	var out []string
	for _, c := range checks {
		s := string(c.Status)
		if c.Approval != "" {
			s += ":" + string(c.Approval)
		}
		if c.Reason != "" {
			s += ":" + c.Reason
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func (f *fixture) lists(t *testing.T) PrivateAddresses {
	t.Helper()
	l, err := f.svc.PrivateAddresses(f.ctx, f.admin, nil, 0)
	if err != nil || int(l.PendingTotal) != len(l.Pending) || int(l.ApprovedTotal) != len(l.Approved) {
		t.Fatalf("lists = %+v, %v", l, err)
	}
	return l
}

func TestPrivateAddressLifecycle(t *testing.T) {
	f := newFixture(t)
	in, dns := portalInput("10.20.4.15")
	in.Scope.Hosts = append(in.Scope.Hosts, scope.Host{Name: "www.example.com", Port: 443}, scope.Host{Name: "gone.example.com", Port: 443})
	*f.dns = *dns
	f.dns.names["gone.example.com"] = nil
	tg := f.add(t, in)
	if got := checks(tg); got != "private:pending public unresolved" {
		t.Fatalf("checks = %s", got)
	}
	l := f.lists(t)
	if len(l.Pending) != 1 || len(l.Approved) != 0 {
		t.Fatalf("lists = %+v", l)
	}
	a := l.Pending[0]
	if a.Address.String() != "10.20.4.15" || a.Host != (scope.Host{Name: portal, Port: 8080}) || a.TargetName != "portal" ||
		a.ProjectName != "acme-webshop" || a.RequestedBy.Username != "manager" || a.DecidedBy != nil {
		t.Fatalf("request = %+v", a)
	}

	long := strings.Repeat("a", 201)
	_, err := f.svc.Refuse(f.ctx, f.admin, a.ID, long, meta)
	wantErr(t, "long reason", err, ErrInvalidReason)
	_, err = f.svc.Revoke(f.ctx, f.admin, a.ID, meta)
	wantErr(t, "revoke a request", err, ErrAddressChanged)
	_, err = f.svc.RequestAddresses(f.ctx, f.manager, f.project, tg.ID, meta)
	wantErr(t, "nothing refused", err, ErrNothingToRequest)

	if a, err = f.svc.Refuse(f.ctx, f.admin, a.ID, " Production ", meta); err != nil || a.Status != ApprovalRefused || a.DecidedBy.Username != "root" {
		t.Fatalf("refused = %+v, %v", a, err)
	}
	// Saving again does not ask again on its own.
	if tg = f.save(t, tg); checks(tg) != "private:refused:Production public unresolved" || len(f.lists(t).Pending) != 0 {
		t.Fatalf("after the refusal: %s", checks(tg))
	}
	if tg, err = f.svc.RequestAddresses(f.ctx, f.manager, f.project, tg.ID, meta); err != nil || checks(tg) != "private:pending public unresolved" {
		t.Fatalf("asked again = %s, %v", checks(tg), err)
	}
	if _, err = f.svc.Approve(f.ctx, f.admin, a.ID, meta); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Approve(f.ctx, f.admin, a.ID, meta)
	wantErr(t, "approved twice", err, ErrAddressChanged)
	if l = f.lists(t); len(l.Pending) != 0 || len(l.Approved) != 1 {
		t.Fatalf("lists = %+v", l)
	}
	if l, err = f.svc.PrivateAddresses(f.ctx, f.admin, nil, 1); err != nil || len(l.Approved) != 0 || l.ApprovedTotal != 1 {
		t.Fatalf("next page = %+v, %v", l, err)
	}
	if _, err = f.svc.Revoke(f.ctx, f.admin, a.ID, meta); err != nil {
		t.Fatal(err)
	}
	if tg = f.save(t, tg); checks(tg) != "private:revoked public unresolved" || tg.Version != 1 {
		t.Fatalf("after revoking: %s", checks(tg))
	}

	var got []string
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if !strings.HasPrefix(e.Action, "private_address_") {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal(e.Details, &d)
		if d["target_name"] != "portal" || d["host"] != portal || d["port"] != float64(8080) || d["address"] != "10.20.4.15" {
			t.Errorf("%s: %v", e.Action, d)
		}
		got = append(got, strings.TrimPrefix(e.Action, "private_address_"))
	}
	if fmt.Sprint(got) != "[requested refused requested approved revoked]" {
		t.Errorf("audit = %v", got)
	}
}

// An approval is for one host, port and address (SEC-02).
func TestApprovalsAreNarrow(t *testing.T) {
	f := newFixture(t)
	in, dns := portalInput("10.20.4.15")
	*f.dns = *dns
	tg := f.add(t, in)
	approve := func() {
		t.Helper()
		for _, a := range f.lists(t).Pending {
			if _, err := f.svc.Approve(f.ctx, f.admin, a.ID, meta); err != nil {
				t.Fatal(err)
			}
		}
	}
	approve()
	step := func(what, want string, pending int) {
		t.Helper()
		tg = f.save(t, tg)
		if got := checks(tg); got != want || len(f.lists(t).Pending) != pending {
			t.Fatalf("%s: %s, want %s; pending %d, want %d", what, got, want, len(f.lists(t).Pending), pending)
		}
	}
	step("same address", "private:approved", 0)
	f.dns.names[portal] = []string{"10.20.4.15", "10.20.4.16"}
	step("a second address", "private:pending", 1)
	f.dns.names[portal] = []string{"10.20.4.15"}
	step("the request for an address it no longer has goes away", "private:approved", 0)
	f.dns.names[portal] = []string{"192.168.1.1"}
	step("another address", "private:pending", 1)
	f.dns.names[portal] = nil
	step("a failed lookup keeps the request", "unresolved", 1)
	f.dns.names[portal] = []string{"1.1.1.1"}
	step("public now", "public", 0)
	f.dns.names[portal] = []string{"10.20.4.15"}
	step("the approved address again", "private:approved", 0)
	tg.Scope.Hosts = append(tg.Scope.Hosts, scope.Host{Name: portal, Port: 9090})
	step("another port", "private:approved private:pending", 1)
	tg.Scope.Hosts, tg.StartURL = tg.Scope.Hosts[1:], "http://"+portal+":9090/"
	step("host removed", "private:pending", 1)
	tg.Scope.Hosts = append(tg.Scope.Hosts, scope.Host{Name: portal, Port: 8080})
	step("added again: its approval went with it", "private:pending private:pending", 2)

	in.Name = "other target"
	if other := f.add(t, in); checks(other) != "private:pending" {
		t.Errorf("another target: %s", checks(other))
	}
}

// Sign-in hosts are looked up and approved like the rest, and an approval to
// sign in is not one to test the host.
func TestPrivateSignInHosts(t *testing.T) {
	f := newFixture(t)
	_, dns := portalInput("10.20.4.15")
	*f.dns = *dns
	in, host := input(), scope.Host{Name: portal, Port: 8080}
	in.Scope.SignIn = []scope.Host{host}
	tg := f.authorise(t, f.add(t, in))
	if checks(tg) != "public" || checkText(tg.SignInChecks) != "private:pending" {
		t.Fatalf("checks = %s, %s", checks(tg), checkText(tg.SignInChecks))
	}
	// It waits, and black box scans do not.
	if err := tg.Scannable(); err != nil {
		t.Errorf("scannable: %v", err)
	}
	approve := func(signIn bool) {
		t.Helper()
		l := f.lists(t)
		if len(l.Pending) != 1 || l.Pending[0].Host != host || l.Pending[0].SignIn != signIn {
			t.Fatalf("pending = %+v", l.Pending)
		}
		if a, err := f.svc.Approve(f.ctx, f.admin, l.Pending[0].ID, meta); err != nil || a.SignIn != signIn {
			t.Fatalf("approved = %+v, %v", a, err)
		}
	}
	approve(true)
	tg.Scope.Hosts, tg.Scope.SignIn = append(tg.Scope.Hosts, host), nil
	if tg = f.save(t, tg); checks(tg) != "public private:pending" || len(tg.SignInChecks) != 0 {
		t.Fatalf("to test it: %s", checks(tg))
	}
	tg = f.authorise(t, tg)
	wantErr(t, "scannable", tg.Scannable(), ErrNotApproved)
	approve(false)
	tg.Scope.Hosts, tg.Scope.SignIn = tg.Scope.Hosts[:1], []scope.Host{host}
	if tg = f.save(t, tg); checkText(tg.SignInChecks) != "private:approved" || !tg.Authorised() {
		t.Fatalf("only to sign in: %s", checkText(tg.SignInChecks))
	}

	// What nobody can approve is said of the right list.
	f.dns.names["meta.example.com"] = []string{"169.254.169.254"}
	in.Name, in.Scope.SignIn = "other", []scope.Host{{Name: "login.example.com", Port: 443}, {Name: "meta.example.com", Port: 443}, {Name: "localhost", Port: 8090}}
	_, err := f.svc.Add(f.ctx, f.manager, f.project, in, meta)
	var bad *InvalidError
	if !errors.As(err, &bad) || len(bad.Fields) != 2 || bad.Fields[0].Field != FieldSignIn || *bad.Fields[0].Index != 1 || bad.Fields[0].Reason != ReasonAddress ||
		bad.Fields[1].Field != FieldSignIn || *bad.Fields[1].Index != 2 || bad.Fields[1].Reason != ReasonWhisker {
		t.Errorf("err = %+v", err)
	}
}

func TestAddressesNobodyCanApprove(t *testing.T) {
	f := newFixture(t)
	for _, addrs := range [][]string{{"127.0.0.1"}, {"169.254.169.254"}, {"172.20.0.5"}, {"1.1.1.1", "::1"}, {"::ffff:127.0.0.1"}} {
		in, dns := portalInput(addrs...)
		*f.dns = *dns
		_, err := f.svc.Add(f.ctx, f.manager, f.project, in, meta)
		var bad *InvalidError
		if !errors.As(err, &bad) || len(bad.Fields) != 1 || bad.Fields[0].Field != FieldHosts || *bad.Fields[0].Index != 0 || bad.Fields[0].Reason != ReasonAddress {
			t.Errorf("%v: %v", addrs, err)
		}
	}
	// Without the gateway nothing is known, so nothing is saved.
	f.dns.err = gateway.ErrUnavailable
	_, err := f.svc.Add(f.ctx, f.manager, f.project, input(), meta)
	wantErr(t, "no gateway", err, gateway.ErrUnavailable)
	if ts, err := f.svc.List(f.ctx, f.manager, f.project); err != nil || len(ts) != 0 {
		t.Errorf("saved anyway: %+v, %v", ts, err)
	}
}

func TestPrivateAddressAccess(t *testing.T) {
	f := newFixture(t)
	in, dns := portalInput("10.20.4.15")
	*f.dns = *dns
	tg := f.add(t, in)
	id := f.lists(t).Pending[0].ID

	// What the people of the project get never has the address.
	if b := fmt.Sprintf("%+v", tg); strings.Contains(b, "10.20.4.15") {
		t.Errorf("the target shows its private address: %s", b)
	}
	for _, p := range []auth.Principal{f.manager, f.viewer, f.outsider} {
		_, err := f.svc.PrivateAddresses(f.ctx, p, nil, 0)
		wantErr(t, p.Username+" lists", err, projects.ErrForbidden)
		_, err = f.svc.Approve(f.ctx, p, id, meta)
		wantErr(t, p.Username+" approves", err, projects.ErrForbidden)
		_, err = f.svc.Refuse(f.ctx, p, id, "", meta)
		wantErr(t, p.Username+" refuses", err, projects.ErrForbidden)
		_, err = f.svc.Revoke(f.ctx, p, id, meta)
		wantErr(t, p.Username+" revokes", err, projects.ErrForbidden)
	}
	// Whoever may not save a target cannot make whisker look up names.
	calls := f.dns.calls
	for p, want := range map[*auth.Principal]error{&f.viewer: projects.ErrForbidden, &f.analyst: projects.ErrForbidden, &f.outsider: projects.ErrNotFound} {
		_, err := f.svc.Add(f.ctx, *p, f.project, in, meta)
		wantErr(t, p.Username+" adds", err, want)
		_, err = f.svc.RequestAddresses(f.ctx, *p, f.project, tg.ID, meta)
		wantErr(t, p.Username+" asks", err, want)
	}
	_, err := f.svc.Update(f.ctx, f.outsider, f.other, tg.ID, 1, in, false, meta)
	wantErr(t, "target of another project", err, ErrNotFound)
	if f.dns.calls != calls {
		t.Error("names were looked up for people who may not save the target")
	}
	_, err = f.svc.Approve(f.ctx, f.admin, uuid.New(), meta)
	wantErr(t, "unknown address", err, ErrAddressNotFound)

	// Archived: nothing to decide, but an approval can be taken back.
	in.Name = "second"
	f.add(t, in)
	if _, err := f.svc.Approve(f.ctx, f.admin, id, meta); err != nil {
		t.Fatal(err)
	}
	pending := f.lists(t).Pending
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, meta); err != nil {
		t.Fatal(err)
	}
	if l := f.lists(t); len(l.Pending) != 0 || len(l.Approved) != 1 {
		t.Errorf("archived: %+v", l)
	}
	_, err = f.svc.Approve(f.ctx, f.admin, pending[0].ID, meta)
	wantErr(t, "approve in an archived project", err, projects.ErrArchived)
	if _, err := f.svc.Revoke(f.ctx, f.admin, id, meta); err != nil {
		t.Errorf("revoke in an archived project: %v", err)
	}
}

// localhost is the computer where whisker runs: private, whatever the
// lookup says. Its own port there, and other loopback addresses, are not.
func TestThisComputer(t *testing.T) {
	f := newFixture(t)
	in := input()
	in.StartURL = "http://localhost:3000/"
	in.Scope.Hosts = nil
	for _, h := range []string{"localhost", "app.localhost", "127.0.0.1", "::1"} {
		in.Scope.Hosts = append(in.Scope.Hosts, scope.Host{Name: h, Port: 3000})
	}
	tg := f.add(t, in)
	if got := checks(tg); got != "private:pending private:pending private:pending private:pending" {
		t.Fatalf("checks = %s", got)
	}
	l := f.lists(t)
	for _, a := range l.Pending {
		if !a.ThisComputer() {
			t.Errorf("%s is not this computer: %s", a.Host.Name, a.Address)
		}
	}
	if _, err := f.svc.Approve(f.ctx, f.admin, l.Pending[0].ID, meta); err != nil {
		t.Fatal(err)
	}
	// Saved again, the approval stays and nothing new is asked.
	if tg = f.save(t, tg); len(f.lists(t).Pending) != 3 || len(f.lists(t).Approved) != 1 {
		t.Errorf("saved again: %s, %+v", checks(tg), f.lists(t))
	}

	in.Name = "refused"
	*f.dns = fakeDNS{names: map[string][]string{"trick.example.com": {"127.0.0.1"}, "127.0.0.2": {"127.0.0.2"}, "0.0.0.0": {"0.0.0.0"}}}
	in.Scope.Hosts = []scope.Host{
		{Name: "localhost", Port: 3000}, {Name: "localhost", Port: 8090}, {Name: "127.0.0.1", Port: 8090}, {Name: "::1", Port: 8090},
		{Name: "trick.example.com", Port: 3000}, {Name: "127.0.0.2", Port: 3000}, {Name: "0.0.0.0", Port: 3000},
	}
	_, err := f.svc.Add(f.ctx, f.manager, f.project, in, meta)
	var bad *InvalidError
	if !errors.As(err, &bad) {
		t.Fatalf("refused = %v", err)
	}
	var got []string
	for _, e := range bad.Fields {
		got = append(got, fmt.Sprintf("%d:%s", *e.Index, e.Reason))
	}
	if s := strings.Join(got, " "); s != "1:whisker_itself 2:whisker_itself 3:whisker_itself 4:address_not_allowed 5:address_not_allowed 6:address_not_allowed" {
		t.Errorf("refused = %s", s)
	}
}

func TestPrivateAddressesOfATarget(t *testing.T) {
	f := newFixture(t)
	in, dns := portalInput("10.20.4.15")
	*f.dns = *dns
	first := f.add(t, in)
	in.Name = "second"
	second := f.add(t, in)
	if _, err := f.svc.Approve(f.ctx, f.admin, f.lists(t).Pending[0].ID, meta); err != nil {
		t.Fatal(err)
	}
	var pending, approved int64
	for _, tg := range []Target{first, second} {
		l, err := f.svc.PrivateAddresses(f.ctx, f.admin, &tg.ID, 0)
		if err != nil || len(l.Pending)+len(l.Approved) != 1 {
			t.Fatalf("%s = %+v, %v", tg.Name, l, err)
		}
		for _, a := range append(l.Pending, l.Approved...) {
			if a.TargetID != tg.ID {
				t.Errorf("%s has an address of %s", tg.Name, a.TargetName)
			}
		}
		pending, approved = pending+l.PendingTotal, approved+l.ApprovedTotal
	}
	if pending != 1 || approved != 1 {
		t.Errorf("totals = %d pending, %d approved", pending, approved)
	}
	none := uuid.New()
	if l, err := f.svc.PrivateAddresses(f.ctx, f.admin, &none, 0); err != nil || len(l.Pending)+len(l.Approved) != 0 {
		t.Errorf("unknown target = %+v, %v", l, err)
	}
}

// Hosts saved before there were checks need the target to be saved again.
func TestUncheckedHosts(t *testing.T) {
	f := newFixture(t)
	tg := f.add(t, input())
	if _, err := f.svc.pool.Exec(f.ctx, "UPDATE target_hosts SET checked_at = NULL, resolved = false"); err != nil {
		t.Fatal(err)
	}
	if got, err := f.svc.Get(f.ctx, f.viewer, f.project, tg.ID); err != nil || checks(got) != "unchecked" {
		t.Fatalf("checks = %s, %v", checks(got), err)
	}
	if tg = f.save(t, tg); checks(tg) != "public" || tg.Version != 1 {
		t.Errorf("saved again = %s, version %d", checks(tg), tg.Version)
	}
}
