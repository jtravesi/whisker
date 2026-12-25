// Package gateway is the scope-gateway: the only whisker service with a way
// out to the targets of dynamic scans (SEC-01, SEC-02). It answers the api
// which addresses a name has, and it is the proxy that lets each scan reach
// its scope and nothing else.
//
// It only listens on Unix sockets, each in a volume that it shares with who
// uses it: one for the api, one for the worker, which opens and closes the
// access of scans, and one for each scan. No network reaches it, so scanned
// applications cannot, and a tool's container has only the socket of its own
// scan.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

const (
	// Socket is where the gateway answers the api.
	Socket = "/run/whisker-gateway/resolve.sock"
	// ControlSocket is where it answers the worker.
	ControlSocket = "/run/whisker-control/control.sock"
	// ScansDir has a folder for each scan, named after its ID, with only its
	// ScanSocket. The scan's container mounts that folder and no other.
	ScansDir = "/run/whisker-scans"
	// ScanSocket is the name of a scan's proxy in its folder.
	ScanSocket = "proxy.sock"
)

const (
	lookupTimeout = 5 * time.Second
	clientTimeout = 10 * time.Second
	// A name with more addresses counts as not resolved: leaving some out
	// would hide them.
	maxAddresses = 64
	maxRequest   = 64 << 10
	maxResponse  = 1 << 20
)

// ErrUnavailable: the gateway did not answer, or could not look up a name.
// Nothing is known about the names.
var ErrUnavailable = errors.New("scope-gateway is not available")

// Answer is what the gateway knows about some hosts.
type Answer struct {
	// Addresses of each host. One that does not resolve has none.
	Addresses map[string][]netip.Addr `json:"addresses"`
	// Networks whisker's services are connected to.
	Networks []netip.Prefix `json:"networks"`
	// Ports where whisker is published on the computer it runs on.
	Ports []uint16 `json:"ports"`
}

// Own is what belongs to whisker, which no scan may reach.
type Own struct {
	Networks []netip.Prefix
	Ports    []uint16
}

type request struct {
	Hosts []string `json:"hosts"`
}

// Lookup returns the addresses of a name, like net.Resolver.LookupNetIP.
type Lookup func(ctx context.Context, network, name string) ([]netip.Addr, error)

// Handler answers the api's questions.
func Handler(lookup Lookup, own func() (Own, error), logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /resolve", func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil || len(req.Hosts) > scope.MaxHosts+scope.MaxSignInHosts {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mine, err := own()
		if err != nil {
			// Without them, an address of whisker's own could pass.
			logger.Error("read whisker's own networks", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		found, errs := make([][]netip.Addr, len(req.Hosts)), make([]error, len(req.Hosts))
		var wg sync.WaitGroup
		for i, h := range req.Hosts {
			wg.Go(func() { found[i], errs[i] = resolve(r.Context(), lookup, h, logger) })
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			// Taking it for a name that does not exist would hide where it
			// leads.
			logger.Warn("lookup failed", "error", err)
			http.Error(w, "lookup failed", http.StatusBadGateway)
			return
		}
		ans := Answer{Addresses: make(map[string][]netip.Addr, len(req.Hosts)), Networks: mine.Networks, Ports: mine.Ports}
		for i, h := range req.Hosts {
			ans.Addresses[h] = found[i]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ans)
	})
	return mux
}

// resolve returns the addresses of a host as whisker stores it, or none if
// the name has none. An error means that nothing is known about it.
func resolve(ctx context.Context, lookup Lookup, host string, logger *slog.Logger) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	// Reserved for loopback, whatever a DNS server says (RFC 6761).
	if scope.ThisComputer(host) {
		return []netip.Addr{scope.ThisComputerAddress}, nil
	}
	// The final dot keeps the search domains of the machine out of it. A
	// name without dots needs them.
	name := host
	if strings.Contains(name, ".") {
		name += "."
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	// One family at a time: asked for both, the resolver hides that one of
	// them failed.
	var found []netip.Addr
	for _, family := range []string{"ip4", "ip6"} {
		as, err := lookup(ctx, family, name)
		if err != nil && !noAddresses(err) {
			return nil, err
		}
		found = append(found, as...)
	}
	if len(found) > maxAddresses {
		logger.Warn("too many addresses", "count", len(found))
		return nil, nil
	}
	seen := make(map[netip.Addr]bool, len(found))
	out := make([]netip.Addr, 0, len(found))
	for _, a := range found {
		if a = a.Unmap(); !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// noAddresses says whether a lookup failed because the name does not exist
// or has no addresses of that family. The second error is for names in the
// hosts file.
func noAddresses(err error) bool {
	var dns *net.DNSError
	var addr *net.AddrError
	return errors.As(err, &dns) && dns.IsNotFound || errors.As(err, &addr)
}

// StackOwn returns what belongs to whisker: the networks this process is
// connected to, and what docker-proxy wrote in the file.
func StackOwn(file string) func() (Own, error) {
	return func() (Own, error) {
		networks, err := OwnNetworks()
		if err != nil {
			return Own{}, err
		}
		info, err := stack.Read(file, time.Now())
		if err != nil {
			return Own{}, err
		}
		return Own{Networks: append(networks, info.Networks...), Ports: info.Ports}, nil
	}
}

// OwnNetworks returns the networks this process is connected to.
func OwnNetworks() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, fmt.Errorf("interface address: %w", err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Listen opens the socket, replacing the one a stopped gateway left.
func Listen(ctx context.Context, path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) { //nolint:gosec // G703: fixed, or with a UUID
		return nil, err
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	// Only whisker's own user, which the api, the worker and the containers
	// of tools run as too.
	if err := os.Chmod(path, 0o600); err != nil { //nolint:gosec // G703: as above
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// Client asks a gateway.
type Client struct {
	http     *http.Client
	networks func() ([]netip.Prefix, error)
}

// NewClient returns a client of the gateway on a socket.
func NewClient(socket string) *Client { return &Client{http: onSocket(socket), networks: OwnNetworks} }

func onSocket(path string) *http.Client {
	var d net.Dialer
	return &http.Client{Timeout: clientTimeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", path) },
	}}
}

func ask(ctx context.Context, c *http.Client, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://scope-gateway"+path, body)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return resp, nil
}

// Health checks that the gateway answers.
func (c *Client) Health(ctx context.Context) error {
	resp, err := ask(ctx, c.http, http.MethodGet, "/health", nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	return nil
}

// Resolve returns the addresses of the hosts, and the networks and published
// ports of whisker.
func (c *Client) Resolve(ctx context.Context, hosts []string) (Answer, error) {
	own, err := c.networks()
	if err != nil {
		return Answer{}, fmt.Errorf("read own networks: %w", err)
	}
	b, err := json.Marshal(request{Hosts: hosts})
	if err != nil {
		return Answer{}, err
	}
	resp, err := ask(ctx, c.http, http.MethodPost, "/resolve", strings.NewReader(string(b)))
	if err != nil {
		return Answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var ans Answer
	if resp.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&ans); err != nil {
		return Answer{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	for _, h := range hosts {
		if _, ok := ans.Addresses[h]; !ok {
			return Answer{}, fmt.Errorf("%w: incomplete answer", ErrUnavailable)
		}
	}
	ans.Networks = append(ans.Networks, own...)
	return ans, nil
}
