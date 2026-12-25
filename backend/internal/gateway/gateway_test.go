package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

func fakeOwn(ss ...string) func() (Own, error) {
	return func() (Own, error) {
		networks, err := fakeNetworks(ss...)()
		return Own{Networks: networks, Ports: []uint16{8080}}, err
	}
}

func fakeNetworks(ss ...string) func() ([]netip.Prefix, error) {
	return func() ([]netip.Prefix, error) {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out, nil
	}
}

// serve runs a gateway on a socket and returns a client of it.
func serve(t *testing.T, lookup Lookup, own func() (Own, error)) (*Client, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.sock")
	l, err := Listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Handler(lookup, own, slog.New(slog.DiscardHandler)), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := NewClient(path)
	c.networks = fakeNetworks("172.21.0.0/16")
	return c, path
}

func TestResolve(t *testing.T) {
	asked := make(chan string, 10)
	c, path := serve(t, func(_ context.Context, network, name string) ([]netip.Addr, error) {
		asked <- network + " " + name
		switch network + " " + name {
		case "ip4 portal.internal.example.com.":
			return []netip.Addr{netip.MustParseAddr("::ffff:10.20.4.15"), netip.MustParseAddr("10.20.4.15")}, nil
		case "ip6 portal.internal.example.com.":
			return []netip.Addr{netip.MustParseAddr("fd00::1")}, nil
		case "ip4 intranet":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		case "ip6 intranet":
			// What net.Resolver says of a name in the hosts file.
			return nil, &net.AddrError{Err: "no suitable address found", Addr: name}
		case "ip4 many.example.":
			return make([]netip.Addr, maxAddresses+1), nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}, fakeOwn("172.20.0.0/16"))
	if err := c.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	ans, err := c.Resolve(t.Context(), []string{
		"portal.internal.example.com", "intranet", "many.example", "missing.example", "192.0.2.7", "localhost", "a.localhost",
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string][]string{
		"portal.internal.example.com": {"10.20.4.15", "fd00::1"}, "intranet": {"10.0.0.1"},
		"many.example": nil, "missing.example": nil,
		"192.0.2.7": {"192.0.2.7"}, "localhost": {"127.0.0.1"}, "a.localhost": {"127.0.0.1"},
	} {
		var got []string
		for _, a := range ans.Addresses[host] {
			got = append(got, a.String())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", host, got, want)
		}
	}
	if len(asked) != 8 {
		t.Errorf("%d lookups, want 8: addresses and localhost need none", len(asked))
	}
	if len(ans.Networks) != 2 || !slices.Equal(ans.Ports, []uint16{8080}) {
		t.Errorf("networks = %v, ports = %v, want the gateway's and the client's", ans.Networks, ans.Ports)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, %v", info.Mode(), err)
	}
}

// A target with both of its lists full can be saved.
func TestResolveLimit(t *testing.T) {
	c, _ := serve(t, func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}, fakeOwn("172.20.0.0/16"))
	full := make([]string, scope.MaxHosts+scope.MaxSignInHosts)
	for i := range full {
		full[i] = fmt.Sprintf("%d.%s.example", i, strings.Repeat("a", 60))
	}
	if ans, err := c.Resolve(t.Context(), full); err != nil || len(ans.Addresses) != len(full) {
		t.Errorf("as many hosts as a target may have: %d, %v", len(ans.Addresses), err)
	}
	if _, err := c.Resolve(t.Context(), append(full, "one.more.example")); !errors.Is(err, ErrUnavailable) {
		t.Errorf("too many hosts: %v", err)
	}
}

func TestResolveUnavailable(t *testing.T) {
	c := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	if _, err := c.Resolve(t.Context(), []string{"a.example"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no gateway: %v", err)
	}
	// Not knowing its own networks, the gateway refuses to answer.
	c, _ = serve(t, nil, func() (Own, error) { return Own{}, errors.New("no networks") })
	if _, err := c.Resolve(t.Context(), []string{"192.0.2.1"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no networks: %v", err)
	}
}

// A name that cannot be looked up is not one that does not exist, even if
// only one family fails.
func TestResolveFailedLookup(t *testing.T) {
	for _, broken := range []string{"ip4", "ip6"} {
		c, _ := serve(t, func(_ context.Context, network, _ string) ([]netip.Addr, error) {
			if network == broken {
				return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
			}
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}, fakeOwn())
		if ans, err := c.Resolve(t.Context(), []string{"a.example", "192.0.2.1"}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s failed: %v, %v", broken, ans, err)
		}
	}
}

func TestListenReplacesTheSocketLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

// Its own networks, and those of the rest of the stack. Without the file of
// docker-proxy there is no answer.
func TestStackOwn(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stack.json")
	if own, err := StackOwn(file)(); err == nil {
		t.Errorf("without the file: %+v", own)
	}
	info := stack.Info{Networks: []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")}, Ports: []uint16{8090}, WrittenAt: time.Now()}
	if err := stack.Write(file, info); err != nil {
		t.Fatal(err)
	}
	own, err := StackOwn(file)()
	if err != nil || !slices.Equal(own.Ports, info.Ports) || !slices.Contains(own.Networks, info.Networks[0]) || len(own.Networks) < 2 {
		t.Errorf("own = %+v, %v", own, err)
	}
}

func TestOwnNetworks(t *testing.T) {
	ps, err := OwnNetworks()
	if err != nil || !slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("127.0.0.1")) }) {
		t.Errorf("own networks = %v, %v", ps, err)
	}
}
