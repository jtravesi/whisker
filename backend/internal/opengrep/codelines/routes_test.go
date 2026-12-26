package codelines

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jtravesi/whisker/backend/internal/opengrep/routes"
)

// The routes of the code go last, in what the rest leaves of the output.
func TestRoutesOfTheCode(t *testing.T) {
	const app = "const app = require('express')()\n"
	root := codeRoot(t, map[string]string{
		"app.js":   app + "app.get('/a', require('./lib/h'))\napp.get('/b', require('./link'))\n",
		"lib/h.js": "module.exports = (req, res) => { res.send(req.query.q) }\n",
		"skip.js":  app + "app.get('/not-scanned', require('./lib/h'))\n",
	})
	outside := filepath.Join(t.TempDir(), "secret.js")
	if err := os.WriteFile(outside, []byte("module.exports = (req, res) => {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.js")); err != nil {
		t.Fatal(err)
	}
	first := outputJSON(root, []string{"app.js", "lib/h.js", "link.js", "../x.js"}, "", hitJSON(root, "js-sqli", "app.js", 2, 1))
	_, stdout, _ := flowsRun{first: first, events: goodMemory}.run(t, root)
	parts := Split([]byte(stdout))
	if parts.Flows == nil || parts.Around == nil || !strings.HasPrefix(first, string(parts.Tool)) {
		t.Fatalf("the other lines: %.300q", stdout)
	}
	found, err := routes.Read(parts.Routes)
	if err != nil {
		t.Fatal(err)
	}
	if found.Total != 2 || found.Resolved != 1 || found.Partial || len(found.Routes) != 2 {
		t.Fatalf("got %+v", found)
	}
	if r := found.Routes[0]; r.Path != "/a" || r.File != "app.js" || r.Line != 2 || r.Reason != "" ||
		len(r.Code) != 1 || r.Code[0] != (routes.Place{File: "lib/h.js", From: 1, To: 1}) || len(r.Params) != 1 {
		t.Errorf("first: %+v", r)
	}
	// Links are never followed.
	if r := found.Routes[1]; r.Path != "/b" || r.Reason != routes.ReasonCode || len(r.Code) != 0 {
		t.Errorf("second: %+v", r)
	}

	whole := len(stdout)
	some := false
	for limit := whole + 1; limit > whole-len(parts.Routes)-20; limit -= 5 {
		_, stdout, _ := flowsRun{first: first, events: goodMemory, limit: limit}.run(t, root)
		if len(stdout) > limit {
			t.Fatalf("%d bytes over a limit of %d", len(stdout), limit)
		}
		line := Split([]byte(stdout)).Routes
		if line == nil {
			continue
		}
		found, err := routes.Read(line)
		if err != nil || found.Total != 2 {
			t.Fatalf("limit %d: %+v, %v", limit, found, err)
		}
		some = some || len(found.Routes) == 1
	}
	if !some {
		t.Error("no limit left only some routes")
	}
}
