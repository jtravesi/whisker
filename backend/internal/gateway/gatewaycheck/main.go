// Command gatewaycheck has the parts of `make check-gateway`, which tries the
// scope-gateway with real containers: a small application, the worker that
// opens and closes the access of two scans, and the tool of each scan.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

// Ports of the application. Each scan has one; nobody has the last.
var ports = map[string]int{"1": 8001, "2": 8002, "": 8003}

// handover is what the second scan gets once.
const handover = "for the tool"

func scanID(n string) uuid.UUID { return uuid.MustParse("00000000-0000-4000-8000-00000000000" + n) }

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var err error
	switch args := os.Args[1:]; {
	case len(args) == 2 && args[0] == "prepare":
		err = prepare(args[1])
	case len(args) == 1 && args[0] == "app":
		err = app()
	case len(args) == 1 && args[0] == "open":
		err = open(ctx)
	case len(args) == 3 && args[0] == "scan":
		err = scan(ctx, args[1], args[2])
	case len(args) == 1 && args[0] == "close":
		err = closeAll(ctx)
	default:
		err = errors.New("usage: gatewaycheck prepare DIR | app | open | scan N ADDRESS | close")
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "gatewaycheck:", err)
		os.Exit(1)
	}
}

// prepare writes what docker-proxy would.
func prepare(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: the gateway runs as another user
		return err
	}
	return stack.Write(dir+"/stack.json", stack.Info{
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, WrittenAt: time.Now(),
	})
}

func app() error {
	failed := make(chan error)
	for _, port := range ports {
		srv := &http.Server{
			Addr: fmt.Sprint(":", port), ReadHeaderTimeout: time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "app "+r.Host) //nolint:gosec // G705: only the check reads it
			}),
		}
		go func() { failed <- srv.ListenAndServe() }()
	}
	return <-failed
}

func open(ctx context.Context) error {
	c := gateway.NewControl(gateway.ControlSocket)
	for _, n := range []string{"1", "2"} {
		h := scope.Host{Name: "localhost", Port: ports[n]}
		s := gateway.Scan{
			Mode: gateway.Passive, RequestsPerSecond: 50, Scope: scope.Scope{Hosts: []scope.Host{h}, Excluded: []string{"/logout"}},
			Approved: []gateway.Approval{{Host: h, Address: scope.ThisComputerAddress}},
		}
		if n == "2" {
			s.Handover = gateway.Secret(handover)
		}
		for {
			_, err := c.Open(ctx, scanID(n), s)
			if err == nil {
				break
			}
			// It may be starting.
			if !errors.Is(err, gateway.ErrUnavailable) || ctx.Err() != nil {
				return err
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

// scan is the tool of scan n, with only the folder of its scan.
func scan(ctx context.Context, n, address string) error {
	if n == "2" {
		if got, err := gateway.ReadHandover(ctx, "/scan"); err != nil || string(got) != handover {
			return fmt.Errorf("handover of %d bytes, %w", len(got), err)
		}
	}
	if _, err := gateway.ReadHandover(ctx, "/scan"); err == nil {
		return errors.New("there is a handover, or it can be read twice")
	}
	files, err := os.ReadDir("/scan")
	if err != nil || len(files) != 1 || files[0].Name() != gateway.ScanSocket {
		return fmt.Errorf("the folder of the scan has %v, %w", files, err)
	}
	var d net.Dialer
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"}),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", "/scan/"+gateway.ScanSocket)
		},
	}}
	other := "2"
	if n == "2" {
		other = "1"
	}
	for _, x := range []struct {
		url  string
		want string
	}{
		{fmt.Sprintf("http://localhost:%d/", ports[n]), fmt.Sprintf("app localhost:%d", ports[n])},
		{fmt.Sprintf("http://localhost:%d/logout", ports[n]), string(gateway.ReasonPath)},
		{fmt.Sprintf("http://localhost:%d/", ports[other]), string(gateway.ReasonHost)},
		{fmt.Sprintf("http://localhost:%d/", ports[""]), string(gateway.ReasonHost)},
		{fmt.Sprintf("http://%s:%d/", address, ports[n]), string(gateway.ReasonHost)},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, x.url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		got := resp.Header.Get(gateway.Header)
		if got == "" {
			got = string(b)
		}
		if got != x.want {
			return fmt.Errorf("%s = %q, want %q", x.url, got, x.want)
		}
	}
	// Without the gateway there is no way out.
	direct, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if conn, err := d.DialContext(direct, "tcp", net.JoinHostPort(address, fmt.Sprint(ports[n]))); err == nil {
		_ = conn.Close()
		return errors.New("the tool reaches the application without the gateway")
	}
	return nil
}

func closeAll(ctx context.Context) error {
	c := gateway.NewControl(gateway.ControlSocket)
	for _, n := range []string{"1", "2"} {
		st, err := c.Close(ctx, scanID(n))
		if err != nil {
			return err
		}
		if want := []scope.Host{{Name: "localhost", Port: ports[n]}}; st.Sent != 1 || st.BlockedTotal != 4 || !slices.Equal(st.Answered, want) {
			return fmt.Errorf("scan %s: %+v", n, st)
		}
	}
	return nil
}
