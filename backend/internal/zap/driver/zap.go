package driver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jtravesi/whisker/backend/internal/zap/report"
)

const (
	java        = "/usr/lib/jvm/zap/bin/java"
	zapJar      = "/zap/zap.jar"
	geckodriver = "/usr/local/bin/geckodriver"
	home        = "/tmp/zap"

	startTimeout = 3 * time.Minute
	callTimeout  = 2 * time.Minute
	maxAnswer    = 256 << 20
	// The gateway may take two minutes to answer, and more to give each
	// request its turn.
	requestTimeout = 10 * time.Minute
)

// api calls ZAP's local API.
type api struct {
	base, key string
	http      *http.Client
}

// call runs an action or reads a view, such as core/view/version.
func (a *api) call(ctx context.Context, name string, params map[string]string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/JSON/"+name+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-ZAP-API-Key", a.key)
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := io.LimitReader(resp.Body, maxAnswer)
	if resp.StatusCode != http.StatusOK {
		// ZAP's own error codes, such as url_not_found.
		var e struct{ Code string }
		_ = json.NewDecoder(body).Decode(&e)
		return fmt.Errorf("%s: status %d (%.40q)", name, resp.StatusCode, e.Code)
	}
	if out == nil {
		_, err = io.Copy(io.Discard, body)
		return err
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// tail keeps the end of what ZAP writes, to explain why it stopped.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if extra := len(t.buf) - 4<<10; extra > 0 {
		t.buf = append(t.buf[:0], t.buf[extra:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.buf))
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // closed at once
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	return port, l.Close()
}

// arguments of Java and ZAP. All the traffic goes to the proxy at gateway.
func arguments(cfg report.Config, key string, port int, gateway *net.TCPAddr) []string {
	args := []string{
		// The rest of the memory is for the browser and the files in /tmp.
		"-Xmx" + strconv.FormatInt(max(cfg.MemoryBytes*3/8>>20, 256), 10) + "m",
		"-XX:-UsePerfData", "-Djava.awt.headless=true",
		"-jar", zapJar,
		// Silent: no updates, no news, no telemetry.
		"-daemon", "-silent", "-dir", home, "-host", "127.0.0.1", "-port", strconv.Itoa(port),
	}
	for _, kv := range [][2]string{
		{"api.key", key},
		{"callhome.telemetry.enabled", "false"},
		{"network.connection.httpProxy.enabled", "true"},
		{"network.connection.httpProxy.host", gateway.IP.String()},
		{"network.connection.httpProxy.port", strconv.Itoa(gateway.Port)},
		{"network.connection.timeoutInSecs", strconv.Itoa(int(requestTimeout / time.Second))},
		{"selenium.firefoxDriver", geckodriver},
		// ZAP would only keep a few of the pages with the same issue.
		{"alert.systemicLimit", "0"},
	} {
		args = append(args, "-config", kv[0]+"="+kv[1])
	}
	return args
}

// launch starts ZAP and waits until it answers. stopped closes when its
// process ends, and stop ends it.
func launch(ctx context.Context, cfg report.Config, gateway *net.TCPAddr) (a *api, stopped <-chan struct{}, stop func(), err error) {
	port, err := freePort()
	if err != nil {
		return nil, nil, nil, err
	}
	key := rand.Text()
	// A browser that crashes would fill /tmp with its memory.
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return nil, nil, nil, fmt.Errorf("turn off core dumps: %w", err)
	}
	out := &tail{}
	cmd := exec.CommandContext(ctx, java, arguments(cfg, key, port, gateway)...) //nolint:gosec // fixed program, and settings of the worker
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Dir = "/tmp"
	cmd.Env = []string{
		"HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TMPDIR=/tmp",
		// Firefox asks Mozilla for its settings, and the scan would show those
		// requests as blocked. Its driver gives it an empty address for them,
		// which Firefox only takes with this.
		"MOZ_REMOTE_SETTINGS_DEVTOOLS=1",
	}
	// A group of its own, to end its browsers too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	stop = func() {
		_ = cmd.Cancel()
		<-done
	}
	a = &api{
		base: "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), key: key,
		http: &http.Client{Transport: &http.Transport{Proxy: nil}},
	}
	deadline := time.After(startTimeout)
	for {
		if err := a.call(ctx, "core/view/version", nil, nil); err == nil {
			return a, done, stop, nil
		}
		select {
		case <-done:
			return nil, nil, nil, fmt.Errorf("ZAP stopped while starting: %s", out)
		case <-deadline:
			stop()
			return nil, nil, nil, fmt.Errorf("ZAP does not answer: %s", out)
		case <-ctx.Done():
			stop()
			return nil, nil, nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// forward gives ZAP, which only knows TCP, the scan's socket in the gateway.
// It only listens inside the container.
func forward(ctx context.Context, socket string) (*net.TCPAddr, error) {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(50 * time.Millisecond) // out of files, for now
				continue
			}
			go pass(ctx, conn.(*net.TCPConn), socket)
		}
	}()
	return l.Addr().(*net.TCPAddr), nil
}

func pass(ctx context.Context, conn *net.TCPConn, socket string) {
	defer func() { _ = conn.Close() }()
	var d net.Dialer
	up, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(up, conn)
		_ = up.(*net.UnixConn).CloseWrite()
	})
	_, _ = io.Copy(conn, up)
	// The gateway closes a connection when it is done with it.
	_ = conn.Close()
	wg.Wait()
}

// freeSpace is the part of /tmp that is free, from 0 to 1.
func freeSpace() float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(os.TempDir(), &st); err != nil || st.Blocks == 0 {
		return 1
	}
	return float64(st.Bavail) / float64(st.Blocks)
}
