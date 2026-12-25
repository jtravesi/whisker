package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Response size caps. Job output is capped again by the caller.
const (
	maxJSONResponse = 1 << 20
	maxErrorBody    = 4 << 10
)

// APIError is a non-2xx answer from the Engine API or the proxy.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("docker api: %d %s", e.Status, e.Message)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

// Client calls the Engine API through the dockerproxy service.
type Client struct {
	base string
	http *http.Client
}

// NewClient returns a client for the proxy at baseURL (http only: the
// proxy is on an internal network).
func NewClient(baseURL string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("docker proxy URL must be http://host:port")
	}
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{base: "http://" + u.Host, http: hc}, nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		var e ErrorResponse
		msg := strings.TrimSpace(string(raw))
		if json.Unmarshal(raw, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return nil, &APIError{Status: resp.StatusCode, Message: msg}
	}
	return resp, nil
}

// call sends a request and decodes a JSON answer into out (unless nil).
func (c *Client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	resp, err := c.do(ctx, method, path, query, body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJSONResponse))
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponse+1))
	if err != nil {
		return err
	}
	if len(raw) > maxJSONResponse {
		return errors.New("docker api: response too large")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("docker api: decode %s: %w", path, err)
	}
	return nil
}

func v(path string) string { return "/" + APIVersion + path }

// Ping checks that the proxy and the daemon answer.
func (c *Client) Ping(ctx context.Context) error {
	return c.call(ctx, http.MethodGet, "/_ping", nil, nil, nil)
}

// ImageExists reports whether ref is present locally. Jobs never pull.
func (c *Client) ImageExists(ctx context.Context, ref string) (bool, error) {
	err := c.call(ctx, http.MethodGet, v("/images/"+ref+"/json"), nil, nil, nil)
	if IsStatus(err, http.StatusNotFound) {
		return false, nil
	}
	return err == nil, err
}

// CreateContainer creates a container and returns its id.
func (c *Client) CreateContainer(ctx context.Context, name string, spec ContainerCreate) (string, error) {
	var out CreateResponse
	err := c.call(ctx, http.MethodPost, v("/containers/create"), url.Values{"name": {name}}, spec, &out)
	if err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", errors.New("docker api: create returned no id")
	}
	return out.ID, nil
}

// Start starts a created container.
func (c *Client) Start(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodPost, v("/containers/"+url.PathEscape(id)+"/start"), nil, nil, nil)
}

// Wait blocks until the container is not running and returns its exit code.
func (c *Client) Wait(ctx context.Context, id string) (int64, error) {
	var out WaitResponse
	err := c.call(ctx, http.MethodPost, v("/containers/"+url.PathEscape(id)+"/wait"),
		url.Values{"condition": {"not-running"}}, nil, &out)
	if err != nil {
		return 0, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return 0, fmt.Errorf("docker api: wait: %s", out.Error.Message)
	}
	return out.StatusCode, nil
}

// Kill sends SIGKILL. A container that is no longer running is not an error.
func (c *Client) Kill(ctx context.Context, id string) error {
	err := c.call(ctx, http.MethodPost, v("/containers/"+url.PathEscape(id)+"/kill"), nil, nil, nil)
	if IsStatus(err, http.StatusConflict) {
		return nil
	}
	return err
}

// Inspect returns the container's state and labels.
func (c *Client) Inspect(ctx context.Context, id string) (ContainerInfo, error) {
	var out ContainerInfo
	err := c.call(ctx, http.MethodGet, v("/containers/"+url.PathEscape(id)+"/json"), nil, nil, &out)
	return out, err
}

// Logs returns the container's stdout and stderr, each capped. At most
// maxRead bytes of the log stream are read (the daemon's log file size
// bounds it already): a longer stream is cut and both streams are marked
// truncated.
func (c *Client) Logs(ctx context.Context, id string, maxStdout, maxStderr int, maxRead int64) (Output, error) {
	resp, err := c.do(ctx, http.MethodGet, v("/containers/"+url.PathEscape(id)+"/logs"),
		url.Values{"stdout": {"1"}, "stderr": {"1"}}, nil)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	lr := &io.LimitedReader{R: resp.Body, N: maxRead}
	out, err := Demux(lr, maxStdout, maxStderr)
	if err != nil && lr.N == 0 {
		out.StdoutTruncated, out.StderrTruncated = true, true
		return out, nil
	}
	if err == nil && lr.N == 0 {
		// Exactly at the limit: anything after it was not read.
		if n, _ := resp.Body.Read(make([]byte, 1)); n > 0 {
			out.StdoutTruncated, out.StderrTruncated = true, true
		}
	}
	return out, err
}

// Tail returns the last lines of a container's stdout, at most maxBytes of
// them. The container may be running.
func (c *Client) Tail(ctx context.Context, id string, lines, maxBytes int) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, v("/containers/"+url.PathEscape(id)+"/logs"),
		url.Values{"stdout": {"1"}, "tail": {strconv.Itoa(lines)}}, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	lr := &io.LimitedReader{R: resp.Body, N: int64(maxBytes)}
	out, err := Demux(lr, maxBytes, 1)
	if err != nil && lr.N > 0 {
		return nil, err
	}
	return out.Stdout, nil
}

// Remove force-removes a container. A container that is already gone is
// not an error.
func (c *Client) Remove(ctx context.Context, id string) error {
	err := c.call(ctx, http.MethodDelete, v("/containers/"+url.PathEscape(id)), url.Values{"force": {"1"}}, nil, nil)
	if IsStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// ListContainers lists the stack's job containers, running or not.
func (c *Client) ListContainers(ctx context.Context, stack string) ([]ContainerSummary, error) {
	var out []ContainerSummary
	err := c.call(ctx, http.MethodGet, v("/containers/json"), url.Values{"all": {"1"}, "filters": {ManagedFilter(stack)}}, nil, &out)
	return out, err
}

// CreateVolume creates a named local volume.
func (c *Client) CreateVolume(ctx context.Context, spec VolumeCreate) error {
	return c.call(ctx, http.MethodPost, v("/volumes/create"), nil, spec, nil)
}

// RemoveVolume removes a volume. A volume that is already gone is not an
// error; one still in use answers 409 (see IsStatus).
func (c *Client) RemoveVolume(ctx context.Context, name string) error {
	err := c.call(ctx, http.MethodDelete, v("/volumes/"+url.PathEscape(name)), nil, nil, nil)
	if IsStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// ListVolumes lists the stack's volumes.
func (c *Client) ListVolumes(ctx context.Context, stack string) ([]Volume, error) {
	var out VolumeList
	err := c.call(ctx, http.MethodGet, v("/volumes"), url.Values{"filters": {ManagedFilter(stack)}}, nil, &out)
	return out.Volumes, err
}

// ManagedFilter is the list filter for the objects of one stack.
func ManagedFilter(stack string) string {
	b, _ := json.Marshal(map[string][]string{"label": {LabelManaged + "=true", LabelStack + "=" + stack}})
	return string(b)
}

// Owned reports whether labels mark an object of the given stack.
func Owned(labels map[string]string, stack string) bool {
	return labels[LabelManaged] == "true" && stack != "" && labels[LabelStack] == stack
}
