package dockerproxy_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/dockerproxy"
	"github.com/jtravesi/whisker/backend/internal/stack"
)

// daemon answers what a proxy asks about its stack, "whisker-test".
func daemon(t *testing.T, answers map[string]string) *dockerproxy.Proxy {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1.45")
		body, ok := answers[path]
		if !ok || r.Method != http.MethodGet {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		// Only what is of this project.
		if path == "/networks" || path == "/containers/json" {
			if f := r.URL.Query().Get("filters"); f != `{"label":["com.docker.compose.project=whisker-test"]}` {
				t.Errorf("%s with filters %s", path, f)
			}
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return dockerproxy.New(policy, srv.URL, srv.Client(), slog.New(slog.DiscardHandler))
}

func stackAnswers() map[string]string {
	web, gone := strings.Repeat("a", 64), strings.Repeat("b", 64)
	return map[string]string{
		"/containers/me/json": `{"Config":{"Labels":{"com.docker.compose.project":"whisker-test"}}}`,
		"/networks": `[{"Name":"f","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"},{"Subnet":"fd00:1::/64"}]}},
			{"Name":"d","IPAM":{"Config":[{"Subnet":"172.19.0.0/16"}]}},{"Name":"none","IPAM":{"Config":null}}]`,
		"/containers/json": fmt.Sprintf(`[{"Id":%q,"Ports":[{"PrivatePort":8080,"PublicPort":49153,"Type":"tcp"},{"PrivatePort":80}]},{"Id":%q}]`, web, gone),
		// Not started yet: only its settings have the port.
		"/containers/" + web + "/json": `{"HostConfig":{"PortBindings":{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8090"},{"HostPort":""}]}}}`,
	}
}

func TestStack(t *testing.T) {
	info, err := daemon(t, stackAnswers()).Stack(t.Context(), "me")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(info.Networks, info.Ports); got != "[172.18.0.0/16 fd00:1::/64 172.19.0.0/16] [8090 49153]" {
		t.Errorf("stack = %s", got)
	}
}

// Whatever is not known is an error, never a stack without networks.
func TestStackUnknown(t *testing.T) {
	for name, change := range map[string]func(map[string]string){
		"not itself":           func(a map[string]string) { delete(a, "/containers/me/json") },
		"not Compose":          func(a map[string]string) { a["/containers/me/json"] = `{"Config":{"Labels":{}}}` },
		"no networks":          func(a map[string]string) { a["/networks"] = `[]` },
		"networks fail":        func(a map[string]string) { delete(a, "/networks") },
		"broken subnet":        func(a map[string]string) { a["/networks"] = `[{"IPAM":{"Config":[{"Subnet":"x"}]}}]` },
		"containers fail":      func(a map[string]string) { delete(a, "/containers/json") },
		"container without id": func(a map[string]string) { a["/containers/json"] = `[{"Id":"../x"}]` },
	} {
		answers := stackAnswers()
		change(answers)
		file := filepath.Join(t.TempDir(), "stack.json")
		if err := daemon(t, answers).WriteStack(t.Context(), "me", file); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := stack.Read(file, time.Now()); err == nil {
			t.Errorf("%s: a file was written", name)
		}
	}
	if _, err := daemon(t, stackAnswers()).Stack(t.Context(), "../networks"); err == nil {
		t.Error("a name with a path was accepted")
	}
}

func TestWriteStack(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stack.json")
	if err := daemon(t, stackAnswers()).WriteStack(t.Context(), "me", file); err != nil {
		t.Fatal(err)
	}
	if info, err := stack.Read(file, time.Now()); err != nil || len(info.Networks) != 3 {
		t.Errorf("file = %+v, %v", info, err)
	}
}

// The worker cannot ask for any of it.
func TestStackIsNotServed(t *testing.T) {
	w := newWorld(t)
	for _, path := range []string{"/v1.45/networks", "/v1.45/networks/x", "/v1.45/info", "/stack"} {
		if status, body := w.do(t, http.MethodGet, path, ""); status != http.StatusForbidden {
			t.Errorf("GET %s = %d %s", path, status, body)
		}
	}
}
