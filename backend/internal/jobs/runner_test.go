package jobs_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/docker/dockertest"
	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/jobs"
)

const (
	image = "whisker-backend:local"
	stack = "whisker_uploads"
)

var policy = dockerproxy.Policy{
	Images: []string{image}, UploadsVolume: "whisker_uploads", TrivyDBVolume: "whisker_trivy-db",
	MaxMemory: 1 << 30, MaxNanoCPUs: 2e9, MaxPids: 256, MaxLogBytes: 64 << 20,
}

// newRunner wires runner -> client -> real proxy -> fake engine, so every
// request the runner makes must pass the proxy's policy.
func newRunner(t *testing.T) (*jobs.Runner, *dockertest.Engine) {
	t.Helper()
	engine := dockertest.New()
	up := httptest.NewServer(engine)
	t.Cleanup(up.Close)
	proxy := httptest.NewServer(dockerproxy.New(policy, up.URL, up.Client(), slog.New(slog.DiscardHandler)))
	t.Cleanup(proxy.Close)
	client, err := docker.NewClient(proxy.URL, proxy.Client())
	if err != nil {
		t.Fatal(err)
	}
	return jobs.NewRunner(client, stack, slog.New(slog.DiscardHandler)), engine
}

func spec() jobs.Spec {
	id := uuid.New()
	return jobs.Spec{
		Kind: "extract", Image: image,
		Entrypoint: []string{"/usr/local/bin/worker"}, Cmd: []string{"extract"},
		Mounts: []jobs.Mount{
			{Volume: "whisker_uploads", Subpath: id.String(), Target: "/in/archive", ReadOnly: true},
			{Volume: docker.CodeVolumeName(id), Target: "/var/lib/whisker/code"},
		},
		Labels: map[string]string{docker.LabelUpload: id.String()},
		Limits: jobs.Limits{NanoCPUs: 1e9, MemoryBytes: 512 << 20, Timeout: 5 * time.Second},
	}
}

func TestSandboxAlwaysApplied(t *testing.T) {
	c := jobs.ContainerSpec(stack, jobs.Spec{Kind: "x", Image: image, Labels: map[string]string{
		docker.LabelManaged: "false", docker.LabelJob: "other", docker.LabelStack: "evil",
	}})
	h := c.HostConfig
	if c.User != jobs.User || h.NetworkMode != "none" || !h.ReadonlyRootfs || !slices.Equal(h.CapDrop, []string{"ALL"}) ||
		!slices.Equal(h.SecurityOpt, []string{"no-new-privileges:true"}) || h.PidsLimit != 64 || h.LogConfig.Type != "json-file" ||
		h.LogConfig.Config["max-size"] == "" {
		t.Fatalf("sandbox missing: %+v", c)
	}
	if c.Labels[docker.LabelManaged] != "true" || c.Labels[docker.LabelJob] != "x" || c.Labels[docker.LabelStack] != stack {
		t.Fatalf("labels overridable: %v", c.Labels)
	}
	if err := policy.CheckCreate(jobs.ContainerSpec(stack, spec())); err != nil {
		t.Fatalf("runner spec breaks the proxy policy: %v", err)
	}
}

func TestTmpfsAndDatabaseFitPolicy(t *testing.T) {
	if c := jobs.ContainerSpec(stack, spec()); c.HostConfig.Tmpfs != nil {
		t.Fatalf("tmpfs nobody asked for: %v", c.HostConfig.Tmpfs)
	}
	s := spec()
	s.TmpfsBytes = 64 << 20
	s.Mounts = append(s.Mounts, jobs.Mount{Volume: "whisker_trivy-db", Subpath: "db-1800000000", Target: "/trivy-cache", ReadOnly: true})
	c := jobs.ContainerSpec(stack, s)
	if got := c.HostConfig.Tmpfs["/tmp"]; got != "size=67108864,mode=1777,noexec,nosuid,nodev" {
		t.Fatalf("tmpfs options %q", got)
	}
	if err := policy.CheckCreate(c); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{ExitCode: 0, Stdout: []byte(`{"status":"ready"}` + "\n"), Stderr: []byte("log line")}
	}
	res, err := r.Run(context.Background(), spec())
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.TimedOut || res.OOMKilled || string(res.Stdout) != `{"status":"ready"}`+"\n" || string(res.Stderr) != "log line" {
		t.Fatalf("got %+v", res)
	}
	if engine.ContainerCount() != 0 {
		t.Fatal("container not removed")
	}
}

func TestRunExitCodeAndOOM(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{ExitCode: 137, OOMKilled: true}
	}
	res, err := r.Run(context.Background(), spec())
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 137 || !res.OOMKilled {
		t.Fatalf("got %+v", res)
	}
	if engine.ContainerCount() != 0 {
		t.Fatal("container not removed")
	}
}

func TestRunTimeout(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour { return dockertest.Behaviour{Block: true} }
	s := spec()
	s.Limits.Timeout = 200 * time.Millisecond
	res, err := r.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatalf("got %+v", res)
	}
	if engine.ContainerCount() != 0 {
		t.Fatal("container not removed")
	}
	killed := false
	for _, req := range engine.Snapshot() {
		if strings.HasSuffix(req.Path, "/kill") {
			killed = true
		}
	}
	if !killed {
		t.Fatal("timed-out job not killed")
	}
}

func TestRunCancelled(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour { return dockertest.Behaviour{Block: true} }
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	_, err := r.Run(ctx, spec())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if engine.ContainerCount() != 0 {
		t.Fatal("cancelled job's container not removed")
	}
}

func TestRunOutputCaps(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{Stdout: []byte(strings.Repeat("o", 100)), Stderr: []byte(strings.Repeat("e", 100))}
	}
	s := spec()
	s.MaxStdout, s.MaxStderr = 10, 20
	res, err := r.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != 10 || len(res.Stderr) != 20 || !res.StdoutTruncated || !res.StderrTruncated {
		t.Fatalf("caps not applied: %d %d", len(res.Stdout), len(res.Stderr))
	}
}

func TestLogMaxSize(t *testing.T) {
	cases := map[int64]string{0: "1024k", 3 << 20: "3072k", 1500: "2k", 1024: "1k"}
	for bytes, want := range cases {
		c := jobs.ContainerSpec(stack, jobs.Spec{Kind: "x", Image: image, LogMaxBytes: bytes})
		if got := c.HostConfig.LogConfig.Config["max-size"]; got != want || c.HostConfig.LogConfig.Config["max-file"] != "1" {
			t.Errorf("%d: max-size %q, want %q", bytes, got, want)
		}
	}
}

// A log stream longer than the job's log file (plus a margin) is cut, and
// the output is marked truncated rather than failing as a Docker error.
func TestRunLogReadLimit(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{Stdout: []byte(strings.Repeat("o", 200<<10))}
	}
	s := spec()
	s.MaxStdout, s.LogMaxBytes = 1<<20, 1<<10
	res, err := r.Run(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !res.StdoutTruncated || len(res.Stdout) >= 200<<10 {
		t.Fatalf("read limit not applied: %d bytes, truncated %v", len(res.Stdout), res.StdoutTruncated)
	}
}

func TestRunDockerErrors(t *testing.T) {
	r, engine := newRunner(t)
	engine.Fail = http.StatusInternalServerError
	if _, err := r.Run(context.Background(), spec()); !errors.Is(err, jobs.ErrDocker) {
		t.Fatalf("engine failure: %v", err)
	}

	client, _ := docker.NewClient("http://127.0.0.1:1", nil)
	down := jobs.NewRunner(client, stack, slog.New(slog.DiscardHandler))
	if _, err := down.Run(context.Background(), spec()); !errors.Is(err, jobs.ErrDocker) {
		t.Fatalf("proxy down: %v", err)
	}
	if err := down.FreshVolume(context.Background(), docker.CodeVolumeName(uuid.New()), nil); !errors.Is(err, jobs.ErrDocker) {
		t.Fatalf("volume with proxy down: %v", err)
	}

	// The proxy refusing the job is a configuration problem, not an outage.
	bad := spec()
	bad.Limits.NanoCPUs = 8e9 // over the proxy's cap
	r2, engine2 := newRunner(t)
	if _, err := r2.Run(context.Background(), bad); !errors.Is(err, jobs.ErrRefused) || errors.Is(err, jobs.ErrDocker) {
		t.Fatalf("refused job: %v", err)
	}
	if engine2.ContainerCount() != 0 {
		t.Fatal("refused job created")
	}
}

func TestRunNeedsLimits(t *testing.T) {
	r, engine := newRunner(t)
	s := spec()
	s.Limits.Timeout = 0
	if _, err := r.Run(context.Background(), s); err == nil {
		t.Fatal("job without a timeout accepted")
	}
	if len(engine.Snapshot()) != 0 {
		t.Fatal("job without limits reached docker")
	}
}

func TestVolumesAndCleanup(t *testing.T) {
	ctx := context.Background()
	r, engine := newRunner(t)
	name := docker.CodeVolumeName(uuid.New())
	if err := r.FreshVolume(ctx, name, map[string]string{docker.LabelUpload: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := r.FreshVolume(ctx, name, nil); err != nil {
		t.Fatalf("recreate: %v", err)
	}
	names, err := r.Volumes(ctx)
	if err != nil || !slices.Equal(names, []string{name}) {
		t.Fatalf("volumes: %v %v", names, err)
	}
	if inUse, err := r.RemoveVolume(ctx, name); err != nil || inUse {
		t.Fatalf("remove: %v %v", inUse, err)
	}
	if engine.HasVolume(name) {
		t.Fatal("volume kept")
	}

	// Volumes of another stack are not listed.
	engine.AddVolume(docker.CodeVolumeName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: "other"})
	if names, err := r.Volumes(ctx); err != nil || len(names) != 0 {
		t.Fatalf("other stack's volume listed: %v %v", names, err)
	}

	// Leftover job containers of the kind are removed once old enough;
	// others stay, including jobs of another kind, which have their own
	// timeout.
	engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: stack, docker.LabelJob: "extract"})
	engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: stack, docker.LabelJob: "scan-tool"})
	engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: "other", docker.LabelJob: "extract"})
	engine.AddContainer("whisker-api-1", map[string]string{})
	if n, err := r.Cleanup(ctx, "extract", time.Hour); err != nil || n != 0 {
		t.Fatalf("recent job removed: %d %v", n, err)
	}
	if n, err := r.Cleanup(ctx, "extract", -time.Minute); err != nil || n != 1 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	if engine.ContainerCount() != 3 {
		t.Fatal("foreign container or another kind's job touched")
	}
	if n, err := r.Cleanup(ctx, "scan-tool", -time.Minute); err != nil || n != 1 {
		t.Fatalf("cleanup of the other kind: %d %v", n, err)
	}

	// The jobs of one upload, running or not, are removed on demand.
	upload := uuid.NewString()
	engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: stack, docker.LabelUpload: upload})
	engine.AddContainer(docker.JobContainerName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: "other", docker.LabelUpload: upload})
	if n, err := r.RemoveJobs(ctx, docker.LabelUpload, upload); err != nil || n != 1 {
		t.Fatalf("remove jobs: %d %v", n, err)
	}
	if engine.ContainerCount() != 3 {
		t.Fatal("wrong containers removed")
	}
}

func TestRunWatch(t *testing.T) {
	r, engine := newRunner(t)
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{Block: true, Stdout: []byte("line 1\nline 2\n")}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seen atomic.Int32
	s := spec()
	s.WatchEvery = 10 * time.Millisecond
	s.Watch = func(stdout []byte) {
		if !strings.HasSuffix(string(stdout), "line 2\n") {
			t.Errorf("watched %q", stdout)
		}
		if seen.Add(1) == 3 {
			cancel()
		}
	}
	if _, err := r.Run(ctx, s); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// It stops with the job.
	n := seen.Load()
	time.Sleep(50 * time.Millisecond)
	if n < 3 || seen.Load() != n {
		t.Errorf("watched %d times, then %d", n, seen.Load())
	}
}
