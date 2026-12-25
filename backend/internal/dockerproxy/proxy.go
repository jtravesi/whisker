package dockerproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

// Proxy forwards allowed Engine API calls to the daemon. Everything not
// listed in ServeHTTP is denied. Client query strings and bodies are never
// forwarded as sent: the proxy rebuilds every upstream request, and the
// bodies it forwards are its own encoding of what it validated, so the
// daemon cannot read a different document (duplicate or case-folded keys).
type Proxy struct {
	policy   Policy
	upstream string
	client   *http.Client
	logger   *slog.Logger
}

// New returns a proxy that sends requests to upstream (a base URL) with
// client.
func New(policy Policy, upstream string, client *http.Client, logger *slog.Logger) *Proxy {
	return &Proxy{policy: policy, upstream: strings.TrimSuffix(upstream, "/"), client: client, logger: logger}
}

// UnixClient returns an HTTP client that reaches the daemon on its socket.
// Use it with the upstream "http://docker".
func UnixClient(socket string) *http.Client {
	var d net.Dialer
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 8,
	}}
}

var (
	// Container references in paths: ids or names.
	containerRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	fullID       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	logTail      = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)
)

type denial struct {
	status int
	msg    string
}

func (d *denial) Error() string { return d.msg }

func deny(msg string) error { return &denial{status: http.StatusForbidden, msg: msg} }

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, err := p.serve(w, r)
	if err != nil {
		var d *denial
		status, msg := http.StatusBadGateway, "docker daemon unavailable"
		if errors.As(err, &d) {
			status, msg = d.status, d.msg
		}
		writeError(w, status, msg)
		p.logger.WarnContext(r.Context(), "docker api call refused", "method", r.Method, "route", route, "status", status, "reason", err.Error())
		return
	}
	p.logger.DebugContext(r.Context(), "docker api call", "method", r.Method, "route", route)
}

// serve routes one request. It returns the route name for the log.
func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) (string, error) {
	urlPath := r.URL.Path
	if path.Clean(urlPath) != urlPath || strings.Contains(r.URL.RawPath, "%2") {
		return "invalid", deny("path is not allowed")
	}
	if urlPath == "/_ping" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return "ping", deny("method is not allowed")
		}
		return "ping", p.forward(w, r, http.MethodGet, "/_ping", nil, nil)
	}
	rest, ok := strings.CutPrefix(urlPath, "/"+docker.APIVersion+"/")
	if !ok {
		return "unknown", deny("API version is not allowed")
	}
	parts := strings.Split(rest, "/")
	switch {
	case parts[0] == "images" && len(parts) >= 3 && parts[len(parts)-1] == "json":
		ref := strings.Join(parts[1:len(parts)-1], "/")
		if r.Method != http.MethodGet || !slices.Contains(p.policy.Images, ref) {
			return "image inspect", deny("image is not allowed")
		}
		return "image inspect", p.forward(w, r, http.MethodGet, "/images/"+ref+"/json", nil, nil)

	case rest == "containers/create":
		return "container create", p.createContainer(w, r)

	case rest == "containers/json":
		if r.Method != http.MethodGet {
			return "container list", deny("method is not allowed")
		}
		return "container list", p.forward(w, r, http.MethodGet, "/containers/json",
			url.Values{"all": {"1"}, "filters": {docker.ManagedFilter(p.policy.UploadsVolume)}}, nil)

	case parts[0] == "containers" && (len(parts) == 2 || len(parts) == 3):
		return p.containerCall(w, r, parts[1:])

	case rest == "volumes":
		if r.Method != http.MethodGet {
			return "volume list", deny("method is not allowed")
		}
		return "volume list", p.forward(w, r, http.MethodGet, "/volumes", url.Values{"filters": {docker.ManagedFilter(p.policy.UploadsVolume)}}, nil)

	case rest == "volumes/create":
		return "volume create", p.createVolume(w, r)

	case parts[0] == "volumes" && len(parts) == 2:
		if r.Method != http.MethodDelete || !docker.IsCodeVolumeName(parts[1]) {
			return "volume remove", deny("volume is not allowed")
		}
		if err := p.ownedVolume(r.Context(), parts[1]); err != nil {
			return "volume remove", err
		}
		return "volume remove", p.forward(w, r, http.MethodDelete, "/volumes/"+parts[1], nil, nil)
	}
	return "unknown", deny("endpoint is not allowed")
}

func (p *Proxy) createContainer(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return deny("method is not allowed")
	}
	name := r.URL.Query().Get("name")
	if !docker.IsJobContainerName(name) {
		return deny("container name is not allowed")
	}
	var spec docker.ContainerCreate
	if err := decodeStrict(r.Body, &spec); err != nil {
		return deny(err.Error())
	}
	if err := p.policy.CheckCreate(spec); err != nil {
		return deny(err.Error())
	}
	return p.forwardJSON(w, r, "/containers/create", url.Values{"name": {name}}, spec)
}

func (p *Proxy) createVolume(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return deny("method is not allowed")
	}
	var spec docker.VolumeCreate
	if err := decodeStrict(r.Body, &spec); err != nil {
		return deny(err.Error())
	}
	if err := p.policy.CheckVolume(spec); err != nil {
		return deny(err.Error())
	}
	spec.Driver = "local"
	return p.forwardJSON(w, r, "/volumes/create", nil, spec)
}

// containerCall handles calls on one container. The container must carry
// the managed label and this stack's label; the call is then forwarded by its full id, so the
// name cannot be pointed at another container in between.
func (p *Proxy) containerCall(w http.ResponseWriter, r *http.Request, parts []string) (string, error) {
	ref := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	route := "container " + action
	if action == "" {
		route = "container remove"
	}
	allowed := map[string]string{
		"":      http.MethodDelete,
		"json":  http.MethodGet,
		"logs":  http.MethodGet,
		"start": http.MethodPost,
		"wait":  http.MethodPost,
		"kill":  http.MethodPost,
	}
	method, ok := allowed[action]
	if !ok || r.Method != method {
		return route, deny("endpoint is not allowed")
	}
	if !containerRef.MatchString(ref) {
		return route, deny("container reference is not allowed")
	}
	raw, id, err := p.managedContainer(r.Context(), ref)
	if err != nil {
		return route, err
	}
	base := "/containers/" + id
	switch action {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// The daemon's own inspect answer, served as JSON to the worker.
		_, _ = w.Write(raw) //nolint:gosec // JSON API response, not HTML
		return route, nil
	case "logs":
		query := url.Values{"stdout": {"1"}, "stderr": {"1"}, "follow": {"0"}}
		// The last lines of a running job, to see how it goes.
		if tail := r.URL.Query().Get("tail"); tail != "" {
			if !logTail.MatchString(tail) {
				return route, deny("tail is not allowed")
			}
			query.Set("tail", tail)
			query.Del("stderr")
		}
		return route, p.forward(w, r, http.MethodGet, base+"/logs", query, nil)
	case "wait":
		return route, p.forward(w, r, http.MethodPost, base+"/wait", url.Values{"condition": {"not-running"}}, nil)
	case "start", "kill":
		return route, p.forward(w, r, http.MethodPost, base+"/"+action, nil, nil)
	default:
		return route, p.forward(w, r, http.MethodDelete, base, url.Values{"force": {"1"}}, nil)
	}
}

// managedContainer inspects ref upstream and checks the managed label. It
// returns the inspect body and the container's full id.
func (p *Proxy) managedContainer(ctx context.Context, ref string) ([]byte, string, error) {
	resp, err := p.send(ctx, http.MethodGet, "/containers/"+ref+"/json", nil, nil)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", &denial{status: http.StatusNotFound, msg: "no such container"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", errors.New("container inspect failed")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	var info docker.ContainerInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, "", err
	}
	if !fullID.MatchString(info.ID) {
		return nil, "", errors.New("container inspect returned no id")
	}
	if !docker.Owned(info.Config.Labels, p.policy.UploadsVolume) {
		return nil, "", deny("container is not managed by this whisker stack")
	}
	return raw, info.ID, nil
}

// ownedVolume checks upstream that the volume carries this stack's labels.
func (p *Proxy) ownedVolume(ctx context.Context, name string) error {
	resp, err := p.send(ctx, http.MethodGet, "/volumes/"+name, nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return &denial{status: http.StatusNotFound, msg: "no such volume"}
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New("volume inspect failed")
	}
	var info docker.VolumeInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return err
	}
	if info.Name != name || !docker.Owned(info.Labels, p.policy.UploadsVolume) {
		return deny("volume is not managed by this whisker stack")
	}
	return nil
}

func (p *Proxy) forwardJSON(w http.ResponseWriter, r *http.Request, apiPath string, query url.Values, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return p.forward(w, r, http.MethodPost, "/"+docker.APIVersion+apiPath, query, b)
}

// forward sends the rebuilt request and streams the answer back. apiPath
// is versioned here unless it already is (forwardJSON) or is /_ping.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, method, apiPath string, query url.Values, body []byte) error {
	if apiPath != "/_ping" && !strings.HasPrefix(apiPath, "/"+docker.APIVersion+"/") {
		apiPath = "/" + docker.APIVersion + apiPath
	}
	resp, err := p.sendRaw(r.Context(), method, apiPath, query, body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return nil
	}
	_, _ = io.Copy(flushWriter{w}, resp.Body)
	return nil
}

// send calls a versioned API path upstream.
func (p *Proxy) send(ctx context.Context, method, apiPath string, query url.Values, body []byte) (*http.Response, error) {
	return p.sendRaw(ctx, method, "/"+docker.APIVersion+apiPath, query, body)
}

func (p *Proxy) sendRaw(ctx context.Context, method, fullPath string, query url.Values, body []byte) (*http.Response, error) {
	u := p.upstream + fullPath
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// The host is the fixed upstream; the path was rebuilt from validated
	// parts by the caller.
	req, err := http.NewRequestWithContext(ctx, method, u, rd) //nolint:gosec // fixed upstream, validated path
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return p.client.Do(req) //nolint:gosec // fixed upstream, validated path
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(docker.ErrorResponse{Message: "whisker docker proxy: " + msg})
}
