// Package dockertest is an in-memory fake of the Docker Engine API subset
// in package docker, for tests of the client, the proxy and the job runner.
package dockertest

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jtravesi/whisker/backend/internal/docker"
)

// Behaviour is what a created container does when started.
type Behaviour struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	OOMKilled bool
	// Block keeps the container running until it is killed.
	Block bool
}

// Request is one call the engine received.
type Request struct {
	Method string
	Path   string
	Query  string
	Body   []byte
}

// Container is a container the engine knows.
type Container struct {
	ID      string
	Name    string
	Spec    docker.ContainerCreate
	Labels  map[string]string
	Created time.Time
	State   string // created, running, exited
	B       Behaviour
	killed  chan struct{}
}

// Engine is the fake. Its zero value is not usable: call New.
type Engine struct {
	mu         sync.Mutex
	Containers map[string]*Container
	Volumes    map[string]map[string]string
	Requests   []Request
	// OnCreate picks the behaviour of each new container.
	OnCreate func(spec docker.ContainerCreate) Behaviour
	// Fail makes every call answer this status (e.g. 500), if set.
	Fail int
}

// New returns an empty engine.
func New() *Engine {
	return &Engine{Containers: map[string]*Container{}, Volumes: map[string]map[string]string{}}
}

// AddContainer registers a container that was not created through the
// API (e.g. another service's container, without the managed label).
func (e *Engine) AddContainer(name string, labels map[string]string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := &Container{ID: newID(), Name: name, Labels: labels, Created: time.Now(), State: "running", killed: make(chan struct{})}
	e.Containers[c.ID] = c
	return c.ID
}

// Snapshot returns a copy of the requests received so far.
func (e *Engine) Snapshot() []Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Request(nil), e.Requests...)
}

// ContainerCount returns how many containers exist.
func (e *Engine) ContainerCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.Containers)
}

// AddVolume registers a volume that was not created through the API.
func (e *Engine) AddVolume(name string, labels map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Volumes[name] = labels
}

// HasVolume reports whether the volume exists.
func (e *Engine) HasVolume(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.Volumes[name]
	return ok
}

func newID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, docker.ErrorResponse{Message: msg})
}

// find looks a container up by id, id prefix or name. Callers hold mu.
func (e *Engine) find(ref string) *Container {
	if c, ok := e.Containers[ref]; ok {
		return c
	}
	for _, c := range e.Containers {
		if c.Name == ref || (len(ref) >= 12 && strings.HasPrefix(c.ID, ref)) {
			return c
		}
	}
	return nil
}

// matches applies a list call's label filter, as the daemon does.
func matches(r *http.Request, labels map[string]string) bool {
	raw := r.URL.Query().Get("filters")
	if raw == "" {
		return true
	}
	var f map[string][]string
	if json.Unmarshal([]byte(raw), &f) != nil {
		return false
	}
	for _, kv := range f["label"] {
		k, v, _ := strings.Cut(kv, "=")
		if labels[k] != v {
			return false
		}
	}
	return true
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	e.Requests = append(e.Requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body})
	fail := e.Fail
	e.mu.Unlock()
	if fail != 0 {
		errorJSON(w, fail, "engine failure")
		return
	}
	p := r.URL.Path
	if p == "/_ping" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
		return
	}
	rest, ok := strings.CutPrefix(p, "/"+docker.APIVersion+"/")
	if !ok {
		errorJSON(w, http.StatusNotFound, "unknown version")
		return
	}
	parts := strings.Split(rest, "/")
	switch {
	case parts[0] == "images":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Id":"sha256:00"}`))
	case rest == "containers/create" && r.Method == http.MethodPost:
		e.create(w, r, body)
	case rest == "containers/json":
		e.list(w, r)
	case parts[0] == "containers" && len(parts) >= 2:
		e.container(w, r, parts[1:])
	case rest == "volumes/create":
		var v docker.VolumeCreate
		_ = json.Unmarshal(body, &v)
		e.mu.Lock()
		e.Volumes[v.Name] = v.Labels
		e.mu.Unlock()
		writeJSON(w, http.StatusCreated, docker.Volume{Name: v.Name, Labels: v.Labels})
	case rest == "volumes":
		e.mu.Lock()
		var out docker.VolumeList
		for name, labels := range e.Volumes {
			if matches(r, labels) {
				out.Volumes = append(out.Volumes, docker.Volume{Name: name, Labels: labels})
			}
		}
		e.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
	case parts[0] == "volumes" && len(parts) == 2 && r.Method == http.MethodGet:
		e.mu.Lock()
		labels, ok := e.Volumes[parts[1]]
		e.mu.Unlock()
		if !ok {
			errorJSON(w, http.StatusNotFound, "no such volume")
			return
		}
		writeJSON(w, http.StatusOK, docker.VolumeInfo{Name: parts[1], Labels: labels})
	case parts[0] == "volumes" && len(parts) == 2 && r.Method == http.MethodDelete:
		e.mu.Lock()
		_, ok := e.Volumes[parts[1]]
		inUse := false
		for _, c := range e.Containers {
			for _, m := range c.Spec.HostConfig.Mounts {
				if m.Source == parts[1] && c.State == "running" {
					inUse = true
				}
			}
		}
		if ok && !inUse {
			delete(e.Volumes, parts[1])
		}
		e.mu.Unlock()
		switch {
		case !ok:
			errorJSON(w, http.StatusNotFound, "no such volume")
		case inUse:
			errorJSON(w, http.StatusConflict, "volume is in use")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		errorJSON(w, http.StatusNotFound, "page not found")
	}
}

func (e *Engine) create(w http.ResponseWriter, r *http.Request, body []byte) {
	var spec docker.ContainerCreate
	if err := json.Unmarshal(body, &spec); err != nil {
		errorJSON(w, http.StatusBadRequest, "bad body")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	name := r.URL.Query().Get("name")
	for _, c := range e.Containers {
		if c.Name == name {
			errorJSON(w, http.StatusConflict, "name in use")
			return
		}
	}
	var b Behaviour
	if e.OnCreate != nil {
		b = e.OnCreate(spec)
	}
	c := &Container{
		ID: newID(), Name: name, Spec: spec, Labels: spec.Labels, Created: time.Now(),
		State: "created", B: b, killed: make(chan struct{}),
	}
	e.Containers[c.ID] = c
	writeJSON(w, http.StatusCreated, docker.CreateResponse{ID: c.ID})
}

func (e *Engine) list(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []docker.ContainerSummary{}
	for _, c := range e.Containers {
		if !matches(r, c.Labels) {
			continue
		}
		out = append(out, docker.ContainerSummary{ID: c.ID, Names: []string{"/" + c.Name}, Created: c.Created.Unix(), Labels: c.Labels, State: c.State})
	}
	writeJSON(w, http.StatusOK, out)
}

func (e *Engine) container(w http.ResponseWriter, r *http.Request, parts []string) {
	e.mu.Lock()
	c := e.find(parts[0])
	e.mu.Unlock()
	if c == nil {
		errorJSON(w, http.StatusNotFound, "no such container")
		return
	}
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	switch action {
	case "":
		e.mu.Lock()
		delete(e.Containers, c.ID)
		if c.State == "running" {
			close(c.killed)
		}
		e.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "json":
		e.mu.Lock()
		info := docker.ContainerInfo{ID: c.ID, Created: c.Created.Format(time.RFC3339Nano)}
		info.Config.Labels = c.Labels
		info.State.Status = c.State
		info.State.Running = c.State == "running"
		if c.State == "exited" {
			info.State.ExitCode = c.B.ExitCode
			info.State.OOMKilled = c.B.OOMKilled
		}
		e.mu.Unlock()
		writeJSON(w, http.StatusOK, info)
	case "start":
		e.mu.Lock()
		if c.B.Block {
			c.State = "running"
		} else {
			c.State = "exited"
		}
		e.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "kill":
		e.mu.Lock()
		running := c.State == "running"
		if running {
			c.State = "exited"
			c.B.ExitCode = 137
			close(c.killed)
		}
		e.mu.Unlock()
		if !running {
			errorJSON(w, http.StatusConflict, "not running")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "wait":
		e.mu.Lock()
		running := c.State == "running"
		e.mu.Unlock()
		if running {
			select {
			case <-c.killed:
			case <-r.Context().Done():
				return
			}
		}
		e.mu.Lock()
		code := c.B.ExitCode
		e.mu.Unlock()
		writeJSON(w, http.StatusOK, docker.WaitResponse{StatusCode: int64(code)})
	case "logs":
		e.mu.Lock()
		stdout, stderr := c.B.Stdout, c.B.Stderr
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(Frame(1, stdout))
		_, _ = w.Write(Frame(2, stderr))
	default:
		errorJSON(w, http.StatusNotFound, "page not found")
	}
}

// Frame encodes one multiplexed log frame.
func Frame(stream byte, payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	h := make([]byte, 8, 8+len(payload))
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(payload))) //nolint:gosec // test payloads are small
	return append(h, payload...)
}
