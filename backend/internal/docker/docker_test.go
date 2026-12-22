package docker_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/docker/dockertest"
)

func TestDemux(t *testing.T) {
	var stream []byte
	stream = append(stream, dockertest.Frame(1, []byte("hello "))...)
	stream = append(stream, dockertest.Frame(2, []byte("warn\n"))...)
	stream = append(stream, dockertest.Frame(1, []byte("world"))...)

	out, err := docker.Demux(bytes.NewReader(stream), 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Stdout) != "hello world" || string(out.Stderr) != "warn\n" || out.StdoutTruncated || out.StderrTruncated {
		t.Fatalf("got %+v", out)
	}

	out, err = docker.Demux(bytes.NewReader(stream), 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Stdout) != "hello wo" || string(out.Stderr) != "wa" || !out.StdoutTruncated || !out.StderrTruncated {
		t.Fatalf("caps not applied: %+v", out)
	}
}

func TestDemuxMalformed(t *testing.T) {
	cases := map[string][]byte{
		"bad header":     {1, 1, 0, 0, 0, 0, 0, 1, 'x'},
		"unknown stream": {9, 0, 0, 0, 0, 0, 0, 1, 'x'},
		"short header":   {1, 0, 0},
		"short payload":  {1, 0, 0, 0, 0, 0, 0, 5, 'x'},
		"short dropped":  {1, 0, 0, 0, 0xff, 0, 0, 0, 'x'},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := docker.Demux(bytes.NewReader(in), 1, 1); err == nil {
				t.Fatal("malformed stream accepted")
			}
		})
	}
}

func FuzzDemux(f *testing.F) {
	f.Add(append(dockertest.Frame(1, []byte("out")), dockertest.Frame(2, []byte("err"))...), 2, 2)
	f.Add([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, 10, 10)
	f.Fuzz(func(t *testing.T, in []byte, maxOut, maxErr int) {
		maxOut, maxErr = max(maxOut, 0)%4096, max(maxErr, 0)%4096
		out, _ := docker.Demux(bytes.NewReader(in), maxOut, maxErr)
		if len(out.Stdout) > maxOut || len(out.Stderr) > maxErr {
			t.Fatalf("caps exceeded: %d/%d > %d/%d", len(out.Stdout), len(out.Stderr), maxOut, maxErr)
		}
	})
}

func TestNewClientURL(t *testing.T) {
	for _, u := range []string{"", "unix:///var/run/docker.sock", "https://proxy:2375", "http://proxy:2375/x", "http://u:p@proxy:2375", "http://proxy:2375?a=1"} {
		if _, err := docker.NewClient(u, nil); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := docker.NewClient("http://docker-proxy:2375", nil); err != nil {
		t.Fatal(err)
	}
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	engine := dockertest.New()
	engine.OnCreate = func(docker.ContainerCreate) dockertest.Behaviour {
		return dockertest.Behaviour{ExitCode: 3, Stdout: []byte("out"), Stderr: []byte("err")}
	}
	srv := httptest.NewServer(engine)
	defer srv.Close()
	c, err := docker.NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.ImageExists(ctx, "whisker-backend:local"); err != nil || !ok {
		t.Fatalf("image: %v %v", ok, err)
	}
	name := docker.JobContainerName(uuid.New())
	owned := map[string]string{docker.LabelManaged: "true", docker.LabelStack: "s1"}
	id, err := c.CreateContainer(ctx, name, docker.ContainerCreate{Image: "img", Labels: owned})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	code, err := c.Wait(ctx, id)
	if err != nil || code != 3 {
		t.Fatalf("wait: %d %v", code, err)
	}
	if err := c.Kill(ctx, id); err != nil {
		t.Fatalf("kill of an exited container: %v", err)
	}
	info, err := c.Inspect(ctx, id)
	if err != nil || info.State.ExitCode != 3 {
		t.Fatalf("inspect: %+v %v", info, err)
	}
	out, err := c.Logs(ctx, id, 10, 10, 1<<20)
	if err != nil || string(out.Stdout) != "out" || string(out.Stderr) != "err" {
		t.Fatalf("logs: %+v %v", out, err)
	}
	engine.AddContainer("other-stack", map[string]string{docker.LabelManaged: "true", docker.LabelStack: "s2"})
	list, err := c.ListContainers(ctx, "s1")
	if err != nil || len(list) != 1 || list[0].ID != id {
		t.Fatalf("list: %v %v", list, err)
	}
	if err := c.Remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, id); err != nil {
		t.Fatalf("remove of a missing container: %v", err)
	}

	vol := docker.CodeVolumeName(uuid.New())
	if err := c.CreateVolume(ctx, docker.VolumeCreate{Name: vol, Labels: owned}); err != nil {
		t.Fatal(err)
	}
	engine.AddVolume(docker.CodeVolumeName(uuid.New()), map[string]string{docker.LabelManaged: "true", docker.LabelStack: "s2"})
	vols, err := c.ListVolumes(ctx, "s1")
	if err != nil || len(vols) != 1 || vols[0].Name != vol {
		t.Fatalf("volumes: %v %v", vols, err)
	}
	if err := c.RemoveVolume(ctx, vol); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveVolume(ctx, vol); err != nil {
		t.Fatalf("remove of a missing volume: %v", err)
	}

	// List calls always carry the managed and stack filter.
	for _, r := range engine.Snapshot() {
		if strings.HasSuffix(r.Path, "/containers/json") || strings.HasSuffix(r.Path, "/volumes") {
			if !strings.Contains(r.Query, "whisker.managed") || !strings.Contains(r.Query, "whisker.stack%3Ds1") {
				t.Errorf("%s without the stack filter: %s", r.Path, r.Query)
			}
		}
	}
	if !docker.Owned(owned, "s1") || docker.Owned(owned, "s2") || docker.Owned(owned, "") {
		t.Fatal("Owned")
	}
}

func TestClientErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"boom"}`))
	}))
	defer srv.Close()
	c, _ := docker.NewClient(srv.URL, srv.Client())
	err := c.Ping(context.Background())
	if !docker.IsStatus(err, http.StatusInternalServerError) || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got %v", err)
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Id":"`))
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2<<20))
		_, _ = w.Write([]byte(`"}`))
	}))
	defer big.Close()
	c, _ = docker.NewClient(big.URL, big.Client())
	if _, err := c.Inspect(context.Background(), "x"); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestNames(t *testing.T) {
	id := uuid.New()
	if !docker.IsJobContainerName(docker.JobContainerName(id)) || !docker.IsCodeVolumeName(docker.CodeVolumeName(id)) {
		t.Fatal("generated names rejected")
	}
	for _, bad := range []string{"whisker-code-", "whisker-code-../x", "whisker-code-" + id.String() + "x", "WHISKER-code-" + id.String(), "whisker_uploads"} {
		if docker.IsCodeVolumeName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if at, ok := docker.TrivyDBTime("db-1797966822"); !ok || at.Unix() != 1797966822 {
		t.Errorf("database version read as %v, %v", at, ok)
	}
	for _, bad := range []string{"", "db-", "db-1", "db-1797966822/x", "../db-1797966822", "db--797966822"} {
		if _, ok := docker.TrivyDBTime(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if docker.IsUUID(strings.ToUpper(id.String())) || docker.IsUUID("../"+id.String()) {
		t.Fatal("non-canonical uuid accepted")
	}
}
