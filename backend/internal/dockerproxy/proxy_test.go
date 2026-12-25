package dockerproxy_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/docker/dockertest"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/jobs"
)

const (
	image   = "whisker-backend:local"
	uploads = "whisker_uploads"
	trivyDB = "whisker_trivy-db"

	gatewayScans = "whisker_gateway-scans"
	scanID       = "3f8f0f0e-5a51-4a53-8a4e-0c0a0b0c0d0e"
)

var policy = dockerproxy.Policy{
	Images: []string{image}, UploadsVolume: uploads, TrivyDBVolume: trivyDB, GatewayScansVolume: gatewayScans,
	MaxMemory: 1 << 30, MaxNanoCPUs: 2e9, MaxPids: 256, MaxLogBytes: 64 << 20,
}

type world struct {
	engine *dockertest.Engine
	proxy  *httptest.Server
}

func newWorld(t *testing.T) *world {
	t.Helper()
	engine := dockertest.New()
	up := httptest.NewServer(engine)
	t.Cleanup(up.Close)
	p := dockerproxy.New(policy, up.URL, up.Client(), slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return &world{engine: engine, proxy: srv}
}

func (w *world) do(t *testing.T, method, path string, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, w.proxy.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := w.proxy.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// validSpec is what the job runner sends.
func validSpec() docker.ContainerCreate {
	id := uuid.New()
	return jobs.ContainerSpec(uploads, jobs.Spec{
		Kind: "extract", Image: image,
		Entrypoint: []string{"/usr/local/bin/worker"}, Cmd: []string{"extract"},
		Mounts: []jobs.Mount{
			{Volume: uploads, Subpath: id.String(), Target: "/in/archive", ReadOnly: true},
			{Volume: docker.CodeVolumeName(id), Target: "/var/lib/whisker/code"},
		},
		Limits: jobs.Limits{NanoCPUs: 1e9, MemoryBytes: 512 << 20, Timeout: 1},
	})
}

func encode(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func createPath() string {
	return "/" + docker.APIVersion + "/containers/create?name=" + docker.JobContainerName(uuid.New())
}

func TestCreateAllowed(t *testing.T) {
	w := newWorld(t)
	status, body := w.do(t, http.MethodPost, createPath(), encode(t, validSpec()))
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, body)
	}
	if w.engine.ContainerCount() != 1 {
		t.Fatal("container not created upstream")
	}
}

func TestCreateLogSizeAtCap(t *testing.T) {
	for _, size := range []string{"64m", "65536k", "1048576", "1k"} {
		w := newWorld(t)
		body := mutate(t, func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = size
		})
		if status, out := w.do(t, http.MethodPost, createPath(), body); status != http.StatusCreated {
			t.Fatalf("%s: status %d: %s", size, status, out)
		}
	}
}

// The cap covers every file the daemon keeps, not one.
func TestCreateLogFilesAtCap(t *testing.T) {
	w := newWorld(t)
	body := mutate(t, func(_, h map[string]any) {
		c := h["LogConfig"].(map[string]any)["Config"].(map[string]any)
		c["max-size"], c["max-file"] = "32m", "2"
	})
	if status, out := w.do(t, http.MethodPost, createPath(), body); status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, out)
	}
}

// mutate returns a valid spec as a generic map, changed by fn: fields the
// docker package does not have can be added this way.
func mutate(t *testing.T, fn func(spec map[string]any, host map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(encode(t, validSpec())), &m); err != nil {
		t.Fatal(err)
	}
	fn(m, m["HostConfig"].(map[string]any))
	return encode(t, m)
}

func tmpfs(target, opts string) func(_, h map[string]any) {
	return func(_, h map[string]any) { h["Tmpfs"] = map[string]string{target: opts} }
}

func dbMount(volume, subpath string, readOnly bool) func(_, h map[string]any) {
	return func(_, h map[string]any) {
		h["Mounts"] = append(h["Mounts"].([]any), map[string]any{
			"Type": "volume", "Source": volume, "Target": "/trivy-cache", "ReadOnly": readOnly,
			"VolumeOptions": map[string]any{"Subpath": subpath},
		})
	}
}

// What a Trivy job asks for on top of the usual sandbox (F-005).
func TestCreateTmpfsAndDatabaseAllowed(t *testing.T) {
	w := newWorld(t)
	body := mutate(t, func(s, h map[string]any) {
		tmpfs("/tmp", docker.TmpfsOptions(256<<20))(s, h)
		dbMount(trivyDB, "db-1800000000", true)(s, h)
	})
	if status, out := w.do(t, http.MethodPost, createPath(), body); status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, out)
	}
}

// What a ZAP job asks for: its socket in the scope-gateway, and room for what
// it visits (F-007).
func TestCreateGatewayFolderAllowed(t *testing.T) {
	w := newWorld(t)
	body := mutate(t, func(s, h map[string]any) {
		tmpfs("/tmp", docker.TmpfsOptions(1<<30))(s, h)
		dbMount(gatewayScans, scanID, true)(s, h)
	})
	if status, out := w.do(t, http.MethodPost, createPath(), body); status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, out)
	}
}

func TestVolumesUnset(t *testing.T) {
	p := policy
	p.TrivyDBVolume, p.GatewayScansVolume = "", ""
	c := validSpec()
	c.HostConfig.Mounts = append(c.HostConfig.Mounts, docker.Mount{
		Type: "volume", Target: "/x", ReadOnly: true, VolumeOptions: &docker.VolumeOptions{Subpath: "db-1800000000"},
	})
	for _, subpath := range []string{"db-1800000000", scanID} {
		c.HostConfig.Mounts[len(c.HostConfig.Mounts)-1].VolumeOptions.Subpath = subpath
		if p.CheckCreate(c) == nil {
			t.Errorf("a volume without a name was allowed, with %s", subpath)
		}
	}
}

func TestCreateDenied(t *testing.T) {
	cases := map[string]func(spec, host map[string]any){
		"privileged":          func(_, h map[string]any) { h["Privileged"] = true },
		"binds":               func(_, h map[string]any) { h["Binds"] = []string{"/:/host"} },
		"cap add":             func(_, h map[string]any) { h["CapAdd"] = []string{"SYS_ADMIN"} },
		"devices":             func(_, h map[string]any) { h["Devices"] = []any{map[string]any{"PathOnHost": "/dev/sda"}} },
		"pid host":            func(_, h map[string]any) { h["PidMode"] = "host" },
		"ipc host":            func(_, h map[string]any) { h["IpcMode"] = "host" },
		"userns host":         func(_, h map[string]any) { h["UsernsMode"] = "host" },
		"sysctls":             func(_, h map[string]any) { h["Sysctls"] = map[string]string{"kernel.x": "1"} },
		"tty":                 func(s, _ map[string]any) { s["Tty"] = true },
		"lowercase privilege": func(_, h map[string]any) { h["privileged"] = true },
		"seccomp unconfined":  func(_, h map[string]any) { h["SecurityOpt"] = []string{"no-new-privileges:true", "seccomp=unconfined"} },
		"no security opt":     func(_, h map[string]any) { delete(h, "SecurityOpt") },
		"root user":           func(s, _ map[string]any) { s["User"] = "0:0" },
		"named user":          func(s, _ map[string]any) { s["User"] = "root" },
		"empty user":          func(s, _ map[string]any) { s["User"] = "" },
		"host network":        func(_, h map[string]any) { h["NetworkMode"] = "host" },
		"bridge network":      func(_, h map[string]any) { h["NetworkMode"] = "bridge" },
		"writable root":       func(_, h map[string]any) { h["ReadonlyRootfs"] = false },
		"caps kept":           func(_, h map[string]any) { h["CapDrop"] = []string{"NET_RAW"} },
		"no memory limit":     func(_, h map[string]any) { h["Memory"] = 0; h["MemorySwap"] = 0 },
		"memory over cap":     func(_, h map[string]any) { h["Memory"] = 2 << 30; h["MemorySwap"] = 2 << 30 },
		"swap":                func(_, h map[string]any) { h["MemorySwap"] = -1 },
		"no cpu limit":        func(_, h map[string]any) { delete(h, "NanoCpus") },
		"no pids limit":       func(_, h map[string]any) { h["PidsLimit"] = -1 },
		"unknown image":       func(s, _ map[string]any) { s["Image"] = "alpine" },
		"image by id":         func(s, _ map[string]any) { s["Image"] = "sha256:abc" },
		"no managed label":    func(s, _ map[string]any) { s["Labels"] = map[string]string{docker.LabelStack: uploads} },
		"no stack label":      func(s, _ map[string]any) { s["Labels"] = map[string]string{docker.LabelManaged: "true"} },
		"other stack":         func(s, _ map[string]any) { s["Labels"].(map[string]any)[docker.LabelStack] = "other_uploads" },
		"other log driver":    func(_, h map[string]any) { h["LogConfig"] = map[string]any{"Type": "syslog"} },
		"unbounded log":       func(_, h map[string]any) { h["LogConfig"] = map[string]any{"Type": "json-file"} },
		"log option":          func(_, h map[string]any) { h["LogConfig"].(map[string]any)["Config"].(map[string]any)["labels"] = "x" },
		"log over cap": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = "65m"
		},
		"log files over cap": func(_, h map[string]any) {
			c := h["LogConfig"].(map[string]any)["Config"].(map[string]any)
			c["max-size"], c["max-file"] = "32m", "3"
		},
		"log files far over cap": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-file"] = "99"
		},
		"log over cap in k": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = "65537k"
		},
		"log in g": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = "1g"
		},
		"log size unit": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = "1t"
		},
		"log size zero": func(_, h map[string]any) {
			h["LogConfig"].(map[string]any)["Config"].(map[string]any)["max-size"] = "0"
		},
		"bind mount": func(_, h map[string]any) {
			h["Mounts"] = []any{map[string]any{"Type": "bind", "Source": "/", "Target": "/host"}}
		},
		"writable uploads": func(_, h map[string]any) {
			h["Mounts"].([]any)[0].(map[string]any)["ReadOnly"] = false
		},
		"whole uploads volume": func(_, h map[string]any) {
			delete(h["Mounts"].([]any)[0].(map[string]any), "VolumeOptions")
		},
		"uploads subpath escape": func(_, h map[string]any) {
			h["Mounts"].([]any)[0].(map[string]any)["VolumeOptions"] = map[string]any{"Subpath": "../x"}
		},
		"uploads tmp dir": func(_, h map[string]any) {
			h["Mounts"].([]any)[0].(map[string]any)["VolumeOptions"] = map[string]any{"Subpath": "tmp"}
		},
		"foreign volume": func(_, h map[string]any) {
			h["Mounts"].([]any)[1].(map[string]any)["Source"] = "whisker_pgdata"
		},
		"code volume subpath": func(_, h map[string]any) {
			h["Mounts"].([]any)[1].(map[string]any)["VolumeOptions"] = map[string]any{"Subpath": "a"}
		},
		"volume driver config": func(_, h map[string]any) {
			h["Mounts"].([]any)[1].(map[string]any)["VolumeOptions"] = map[string]any{"DriverConfig": map[string]any{"Name": "local"}}
		},
		"mount over root": func(_, h map[string]any) {
			h["Mounts"].([]any)[1].(map[string]any)["Target"] = "/"
		},
		"relative target": func(_, h map[string]any) {
			h["Mounts"].([]any)[1].(map[string]any)["Target"] = "code"
		},
		"writable gateway folder": dbMount(gatewayScans, scanID, false),
		"whole gateway volume":    dbMount(gatewayScans, "", true),
		"gateway folder escape":   dbMount(gatewayScans, scanID+"/..", true),
		"gateway folder name":     dbMount(gatewayScans, "db-1800000000", true),
		"tmpfs without options":   tmpfs("/tmp", ""),
		"tmpfs elsewhere":         tmpfs("/etc", docker.TmpfsOptions(1<<20)),
		"tmpfs exec":              tmpfs("/tmp", "size=1048576,mode=1777,exec,nosuid,nodev"),
		"tmpfs extra option":      tmpfs("/tmp", docker.TmpfsOptions(1<<20)+",exec"),
		"tmpfs size twice":        tmpfs("/tmp", "size=1048576,size=99999999999,mode=1777,noexec,nosuid,nodev"),
		"tmpfs over cap":          tmpfs("/tmp", docker.TmpfsOptions(1<<30+1)),
		"tmpfs size zero":         tmpfs("/tmp", docker.TmpfsOptions(0)),
		"second tmpfs": func(_, h map[string]any) {
			h["Tmpfs"] = map[string]string{"/tmp": docker.TmpfsOptions(1 << 20), "/run": docker.TmpfsOptions(1 << 20)}
		},
		"writable database":       dbMount(trivyDB, "db-1800000000", false),
		"whole database volume":   dbMount(trivyDB, "", true),
		"database work directory": dbMount(trivyDB, "work", true),
		"database escape":         dbMount(trivyDB, "db-1800000000/../work", true),
		"other database volume":   dbMount("other_trivy-db", "db-1800000000", true),
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			status, body := w.do(t, http.MethodPost, createPath(), mutate(t, fn))
			if status != http.StatusForbidden {
				t.Fatalf("status %d: %s", status, body)
			}
			if w.engine.ContainerCount() != 0 || len(w.engine.Snapshot()) != 0 {
				t.Fatal("request reached the daemon")
			}
		})
	}
}

func TestCreateBodyAndName(t *testing.T) {
	valid := encode(t, validSpec())
	cases := map[string]struct{ path, body string }{
		"no name":       {"/" + docker.APIVersion + "/containers/create", valid},
		"other name":    {"/" + docker.APIVersion + "/containers/create?name=whisker-api", valid},
		"trailing data": {createPath(), valid + `{}`},
		"not json":      {createPath(), "nope"},
		"null":          {createPath(), "null"},
		"too large":     {createPath(), `{"Image":"` + strings.Repeat("a", 70<<10) + `"}`},
		"old version":   {"/v1.41/containers/create?name=" + docker.JobContainerName(uuid.New()), valid},
		"unversioned":   {"/containers/create?name=" + docker.JobContainerName(uuid.New()), valid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			if status, body := w.do(t, http.MethodPost, c.path, c.body); status != http.StatusForbidden {
				t.Fatalf("status %d: %s", status, body)
			}
			if len(w.engine.Snapshot()) != 0 {
				t.Fatal("request reached the daemon")
			}
		})
	}
}

// The daemon receives the proxy's own encoding: a duplicate key the
// proxy resolved one way cannot be read another way upstream.
func TestCreateReencoded(t *testing.T) {
	w := newWorld(t)
	valid := encode(t, validSpec())
	// Duplicate User: Go's decoder keeps the last value, which passes.
	body := `{"User":"0:0",` + valid[1:]
	status, resp := w.do(t, http.MethodPost, createPath(), body)
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, resp)
	}
	reqs := w.engine.Snapshot()
	got := reqs[len(reqs)-1].Body
	if bytes.Contains(got, []byte(`"0:0"`)) || !bytes.Equal(got, []byte(valid)) {
		t.Fatalf("forwarded body differs from the validated spec:\n%s", got)
	}
}

func TestContainerCallsNeedManagedLabel(t *testing.T) {
	w := newWorld(t)
	foreign := w.engine.AddContainer("whisker-api-1", map[string]string{"com.docker.compose.service": "api"})
	// Another whisker stack's job on the same host.
	otherJob := docker.JobContainerName(uuid.New())
	other := w.engine.AddContainer(otherJob, map[string]string{docker.LabelManaged: "true", docker.LabelStack: "other_uploads"})
	calls := []struct{ method, path string }{
		{http.MethodPost, "/containers/%s/start"},
		{http.MethodPost, "/containers/%s/kill"},
		{http.MethodPost, "/containers/%s/wait"},
		{http.MethodGet, "/containers/%s/json"},
		{http.MethodGet, "/containers/%s/logs"},
		{http.MethodDelete, "/containers/%s"},
	}
	for _, ref := range []string{foreign, "whisker-api-1", foreign[:12], other, otherJob} {
		for _, c := range calls {
			path := "/" + docker.APIVersion + strings.Replace(c.path, "%s", ref, 1)
			if status, body := w.do(t, c.method, path, ""); status != http.StatusForbidden {
				t.Errorf("%s %s: status %d: %s", c.method, path, status, body)
			}
		}
	}
	if w.engine.ContainerCount() != 2 {
		t.Fatal("foreign container removed")
	}
	for _, r := range w.engine.Snapshot() {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.Path, "/json") {
			t.Errorf("only inspects may reach the daemon, got %s %s", r.Method, r.Path)
		}
	}
}

func TestContainerCallsForwardedByID(t *testing.T) {
	w := newWorld(t)
	name := docker.JobContainerName(uuid.New())
	status, body := w.do(t, http.MethodPost, "/"+docker.APIVersion+"/containers/create?name="+name, encode(t, validSpec()))
	if status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, body)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/containers/" + name + "/start?x=1"},
		{http.MethodPost, "/containers/" + name + "/wait?condition=next-exit"},
		{http.MethodGet, "/containers/" + name + "/logs?follow=1"},
		{http.MethodGet, "/containers/" + name + "/json"},
		{http.MethodDelete, "/containers/" + name + "?v=1&link=1"},
	} {
		if status, body := w.do(t, c.method, "/"+docker.APIVersion+c.path, ""); status >= 300 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, status, body)
		}
	}
	for _, r := range w.engine.Snapshot() {
		if strings.Contains(r.Path, name) && !strings.HasSuffix(r.Path, "/json") {
			t.Errorf("forwarded by name: %s %s", r.Method, r.Path)
		}
		switch {
		case strings.HasSuffix(r.Path, "/start"):
			if r.Query != "" {
				t.Errorf("start query forwarded: %q", r.Query)
			}
		case strings.HasSuffix(r.Path, "/wait"):
			if r.Query != "condition=not-running" {
				t.Errorf("wait query: %q", r.Query)
			}
		case strings.HasSuffix(r.Path, "/logs"):
			if r.Query != "follow=0&stderr=1&stdout=1" {
				t.Errorf("logs query: %q", r.Query)
			}
		case r.Method == http.MethodDelete:
			if r.Query != "force=1" {
				t.Errorf("remove query: %q", r.Query)
			}
		}
	}
}

func TestListsForceFilter(t *testing.T) {
	w := newWorld(t)
	for _, p := range []string{"/containers/json?filters=%7B%7D", "/volumes?filters=%7B%7D"} {
		if status, body := w.do(t, http.MethodGet, "/"+docker.APIVersion+p, ""); status != http.StatusOK {
			t.Fatalf("%s: %d %s", p, status, body)
		}
	}
	for _, r := range w.engine.Snapshot() {
		if !strings.Contains(r.Query, "whisker.managed%3Dtrue") || !strings.Contains(r.Query, "whisker.stack%3D"+uploads) {
			t.Errorf("%s without the stack filter: %q", r.Path, r.Query)
		}
	}
}

func TestVolumes(t *testing.T) {
	name := docker.CodeVolumeName(uuid.New())
	managed := map[string]string{docker.LabelManaged: "true", docker.LabelStack: uploads}
	cases := []struct {
		name   string
		body   string
		status int
	}{
		{"valid", encode(t, docker.VolumeCreate{Name: name, Labels: managed}), http.StatusCreated},
		{"driver opts bind", `{"Name":"` + name + `","Labels":{"whisker.managed":"true","whisker.stack":"` + uploads + `"},"DriverOpts":{"type":"none","o":"bind","device":"/"}}`, http.StatusForbidden},
		{"other stack", encode(t, docker.VolumeCreate{Name: name, Labels: map[string]string{docker.LabelManaged: "true", docker.LabelStack: "x"}}), http.StatusForbidden},
		{"other driver", encode(t, docker.VolumeCreate{Name: name, Driver: "nfs", Labels: managed}), http.StatusForbidden},
		{"other name", encode(t, docker.VolumeCreate{Name: "whisker_uploads", Labels: managed}), http.StatusForbidden},
		{"no label", encode(t, docker.VolumeCreate{Name: name}), http.StatusForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if status, body := w.do(t, http.MethodPost, "/"+docker.APIVersion+"/volumes/create", c.body); status != c.status {
				t.Fatalf("status %d: %s", status, body)
			}
		})
	}

	w := newWorld(t)
	for _, n := range []string{"whisker_uploads", "whisker_pgdata", "whisker-code-x"} {
		if status, _ := w.do(t, http.MethodDelete, "/"+docker.APIVersion+"/volumes/"+n, ""); status != http.StatusForbidden {
			t.Errorf("remove %s: status %d", n, status)
		}
	}
	if status, _ := w.do(t, http.MethodDelete, "/"+docker.APIVersion+"/volumes/"+name, ""); status != http.StatusNotFound {
		t.Errorf("remove of a missing code volume: %d", status)
	}
	// A code volume of another stack, or without labels, is not removed.
	otherVol, bareVol := docker.CodeVolumeName(uuid.New()), docker.CodeVolumeName(uuid.New())
	w.engine.AddVolume(otherVol, map[string]string{docker.LabelManaged: "true", docker.LabelStack: "other_uploads"})
	w.engine.AddVolume(bareVol, nil)
	w.engine.AddVolume(name, managed)
	for _, n := range []string{otherVol, bareVol} {
		if status, _ := w.do(t, http.MethodDelete, "/"+docker.APIVersion+"/volumes/"+n, ""); status != http.StatusForbidden {
			t.Errorf("remove of %s: status %d", n, status)
		}
	}
	if !w.engine.HasVolume(otherVol) || !w.engine.HasVolume(bareVol) {
		t.Fatal("foreign volume removed")
	}
	if status, body := w.do(t, http.MethodDelete, "/"+docker.APIVersion+"/volumes/"+name, ""); status != http.StatusNoContent {
		t.Errorf("remove of an owned code volume: %d %s", status, body)
	}
}

func TestEndpointsDenied(t *testing.T) {
	w := newWorld(t)
	id := w.engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: uploads})
	v := "/" + docker.APIVersion
	cases := []struct{ method, path string }{
		{http.MethodPost, v + "/containers/" + id + "/exec"},
		{http.MethodPost, v + "/containers/" + id + "/attach"},
		{http.MethodPut, v + "/containers/" + id + "/archive"},
		{http.MethodGet, v + "/containers/" + id + "/archive"},
		{http.MethodPost, v + "/containers/" + id + "/update"},
		{http.MethodPost, v + "/containers/" + id + "/restart"},
		{http.MethodGet, v + "/containers/" + id + "/export"},
		{http.MethodPost, v + "/containers/" + id + "/start/../exec"},
		{http.MethodPost, v + "/exec/abc/start"},
		{http.MethodPost, v + "/build"},
		{http.MethodPost, v + "/images/create?fromImage=alpine"},
		{http.MethodPost, v + "/images/whisker-backend:local/tag?repo=x"},
		{http.MethodDelete, v + "/images/whisker-backend:local"},
		{http.MethodGet, v + "/images/alpine/json"},
		{http.MethodPost, v + "/commit"},
		{http.MethodGet, v + "/events"},
		{http.MethodGet, v + "/info"},
		{http.MethodGet, v + "/version"},
		{http.MethodPost, v + "/networks/create"},
		{http.MethodPost, v + "/networks/whisker_backend/connect"},
		{http.MethodGet, v + "/volumes/" + docker.CodeVolumeName(uuid.New())},
		{http.MethodPost, v + "/volumes/prune"},
		{http.MethodPost, v + "/containers/prune"},
		{http.MethodPost, v + "/swarm/init"},
		{http.MethodGet, v + "/plugins"},
		{http.MethodPost, v + "/session"},
		{http.MethodPost, "/_ping"},
		{http.MethodGet, v + "/containers/" + id + "%2Fexec"},
		{http.MethodGet, "/v1.57/containers/json"},
	}
	for _, c := range cases {
		status, body := w.do(t, c.method, c.path, "")
		if status != http.StatusForbidden {
			t.Errorf("%s %s: status %d: %s", c.method, c.path, status, body)
		}
	}
	for _, r := range w.engine.Snapshot() {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.Path, "/json") {
			t.Errorf("reached the daemon: %s %s", r.Method, r.Path)
		}
	}
}

func TestPingAndImage(t *testing.T) {
	w := newWorld(t)
	if status, _ := w.do(t, http.MethodGet, "/_ping", ""); status != http.StatusOK {
		t.Fatalf("ping: %d", status)
	}
	if status, _ := w.do(t, http.MethodGet, "/"+docker.APIVersion+"/images/"+image+"/json", ""); status != http.StatusOK {
		t.Fatalf("image inspect: %d", status)
	}
}

func TestUpstreamDown(t *testing.T) {
	p := dockerproxy.New(policy, "http://127.0.0.1:1", http.DefaultClient, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(p)
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/_ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// Anything the policy accepts, once re-encoded, still passes the policy
// and carries the sandbox: nothing privileged can reach the daemon.
func FuzzCreatePolicy(f *testing.F) {
	valid, _ := json.Marshal(validSpec())
	f.Add(valid)
	f.Add([]byte(`{"User":"0:0",` + string(valid[1:])))
	f.Add([]byte(`{"HostConfig":{"Privileged":true}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		engine := dockertest.New()
		up := httptest.NewServer(engine)
		defer up.Close()
		p := dockerproxy.New(policy, up.URL, up.Client(), slog.New(slog.DiscardHandler))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, createPath(), bytes.NewReader(body))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		for _, r := range engine.Snapshot() {
			var spec docker.ContainerCreate
			dec := json.NewDecoder(bytes.NewReader(r.Body))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&spec); err != nil {
				t.Fatalf("forwarded body is not a strict spec: %v", err)
			}
			if err := policy.CheckCreate(spec); err != nil {
				t.Fatalf("forwarded spec breaks the policy: %v", err)
			}
		}
	})
}

func TestLogsTail(t *testing.T) {
	w := newWorld(t)
	name := docker.JobContainerName(uuid.New())
	base := "/" + docker.APIVersion + "/containers/"
	if status, body := w.do(t, http.MethodPost, base+"create?name="+name, encode(t, validSpec())); status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, body)
	}
	for tail, want := range map[string]int{"20": http.StatusOK, "9999": http.StatusOK, "all": 403, "0": 403, "-1": 403, "10000": 403, "2%26follow=1": 403} {
		if status, body := w.do(t, http.MethodGet, base+name+"/logs?follow=1&stderr=1&tail="+tail, ""); status != want {
			t.Errorf("tail=%s: %d %s", tail, status, body)
		}
	}
	for _, r := range w.engine.Snapshot() {
		if strings.HasSuffix(r.Path, "/logs") && r.Query != "follow=0&stdout=1&tail=20" && r.Query != "follow=0&stdout=1&tail=9999" {
			t.Errorf("logs query: %q", r.Query)
		}
	}
}
