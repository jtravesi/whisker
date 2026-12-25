package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// computerName is the computer where whisker runs, as seen from this
// container. Compose gives it its address (extra_hosts).
const computerName = "host.docker.internal"

const (
	dialTimeout    = 10 * time.Second // for one address
	connectTimeout = 30 * time.Second // for all of them, with the lookup
)

// Network is how the gateway reaches the outside.
type Network struct {
	Lookup Lookup
	// Own returns what no scan may reach.
	Own func() (Own, error)
	// Dial connects to an address, never to a name.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

var errComputer = errors.New("address of this computer unknown")

// refusal is why the gateway did not connect to a host.
type refusal struct {
	reason Reason
	// addrs are the addresses that need an approval.
	addrs []netip.Addr
	err   error
}

func (r *refusal) Error() string {
	if r.err != nil {
		return string(r.reason) + ": " + r.err.Error()
	}
	return string(r.reason)
}

func (r *refusal) Unwrap() error { return r.err }

// dial connects to a host of the scope. It looks up the name, checks every
// address that it has now, and connects to one of those same addresses: the
// name is not looked up again, so it cannot lead anywhere else (SEC-02).
func (p *proxy) dial(ctx context.Context, _, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	// Transport finishes a connection even if its request is gone.
	defer context.AfterFunc(p.ctx, cancel)()

	name, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	addrs, err := p.addresses(ctx, scope.Host{Name: name, Port: int(n)})
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		one, cancel := context.WithTimeout(ctx, dialTimeout)
		conn, err := p.network.Dial(one, "tcp", netip.AddrPortFrom(a, uint16(n)).String())
		cancel()
		if err == nil {
			// At once when the scan ends: saying goodbye to a target that no
			// longer reads would hold up the others.
			stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
			return &dialled{conn, stop}, nil
		}
		errs = append(errs, err)
	}
	return nil, &refusal{reason: ReasonUnreachable, err: errors.Join(errs...)}
}

// dialled is a connection that no longer waits for the end of its scan once it
// is closed.
type dialled struct {
	net.Conn
	stop func() bool
}

func (d *dialled) Close() error {
	d.stop()
	return d.Conn.Close()
}

// addresses returns the addresses to connect to for a host, only if the
// scan may reach all the ones it has.
func (p *proxy) addresses(ctx context.Context, h scope.Host) ([]netip.Addr, error) {
	own, err := p.network.Own()
	if err != nil {
		return nil, &refusal{reason: ReasonGateway, err: err}
	}
	port := uint16(h.Port) //nolint:gosec // G115: from a parsed port
	published := slices.Contains(own.Ports, port)
	if scope.ThisComputer(h.Name) {
		if published {
			return nil, &refusal{reason: ReasonAddress}
		}
		if !p.approved(h, scope.ThisComputerAddress) {
			return nil, &refusal{reason: ReasonAddressNotApproved, addrs: []netip.Addr{scope.ThisComputerAddress}}
		}
		addrs, err := p.computer(ctx)
		if err != nil || len(addrs) == 0 {
			return nil, &refusal{reason: ReasonUnreachable, err: errors.Join(errComputer, err)}
		}
		return addrs, nil
	}
	found, err := resolve(ctx, p.network.Lookup, h.Name, p.logger)
	if err != nil || len(found) == 0 {
		return nil, &refusal{reason: ReasonUnresolved, err: err}
	}
	var computer []netip.Addr
	if published {
		// whisker, by another address of its computer.
		if computer, err = p.computer(ctx); err != nil || len(computer) == 0 {
			return nil, &refusal{reason: ReasonGateway, err: errors.Join(errComputer, err)}
		}
	}
	var missing []netip.Addr
	for _, a := range found {
		switch scope.Classify(a, own.Networks) {
		case scope.Public:
		case scope.Private:
			if slices.Contains(computer, a) {
				return nil, &refusal{reason: ReasonAddress}
			}
			if !p.approved(h, a) {
				missing = append(missing, a)
			}
		default:
			return nil, &refusal{reason: ReasonAddress}
		}
	}
	if len(missing) > 0 {
		return nil, &refusal{reason: ReasonAddressNotApproved, addrs: missing}
	}
	return found, nil
}

func (p *proxy) approved(h scope.Host, a netip.Addr) bool {
	return slices.Contains(p.scan.Approved, Approval{Host: h, Address: a})
}

// computer returns the addresses of the computer where whisker runs. Only
// private ones: Docker gives one of its own, so another kind would come from
// a DNS server that answers for that name.
func (p *proxy) computer(ctx context.Context) ([]netip.Addr, error) {
	found, err := resolve(ctx, p.network.Lookup, computerName, p.logger)
	return slices.DeleteFunc(found, func(a netip.Addr) bool { return scope.Classify(a, nil) != scope.Private }), err
}
