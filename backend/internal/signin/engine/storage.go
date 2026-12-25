package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// storage is what a login left in the browser for one site, besides what goes
// in the requests: many single-page applications look there to know whether
// somebody has signed in.
type storage struct {
	Local   map[string]string `json:"local"`
	Session map[string]string `json:"session"`
	// Cookies are those that scripts can read.
	Cookies []string `json:"cookies"`
}

const maxStorage = 1 << 20

const storageScript = `
const all = (s) => Object.fromEntries(Object.keys(s).map((k) => [k, s.getItem(k)]));
return { local: all(localStorage), session: all(sessionStorage), cookies: document.cookie.split("; ").filter((c) => c) };`

// stored reads the storage of the site where the browser is, or of the start
// page if that one is another.
func (e *engine) stored(ctx context.Context) (scope.Host, *storage) {
	if e.browser == nil {
		return scope.Host{}, nil
	}
	now, err := e.current(ctx)
	if err != nil || !e.allowed(now) {
		if e.browser.open(ctx, e.cfg.StartURL) != nil {
			return scope.Host{}, nil
		}
		if now, err = e.current(ctx); err != nil || !e.allowed(now) {
			return scope.Host{}, nil
		}
	}
	var s storage
	if e.browser.frame(ctx, nil) != nil || e.browser.run(ctx, storageScript, &s) != nil || len(s.Local)+len(s.Session)+len(s.Cookies) == 0 {
		return scope.Host{}, nil
	}
	if b, err := json.Marshal(s); err != nil || len(b) > maxStorage {
		return scope.Host{}, nil
	}
	return hostOf(now), &s
}

// page is one that puts everything in its place in another browser, and then
// opens again the address where it is.
func (s *storage) page() string {
	b, _ := json.Marshal(s) // it writes < so that it cannot end the script
	return `<!doctype html><html><head><title>whisker</title><script>
const s = ` + string(b) + `;
const put = (to, all) => { for (const k in all) try { to.setItem(k, all[k]); } catch {} };
try { put(localStorage, s.local); put(sessionStorage, s.session); } catch {}
for (const c of s.cookies) document.cookie = c + "; path=/";
location.reload();
</script></head><body></body></html>`
}

// opens says whether a request is for a page, and not for a part of one.
func opens(r *http.Request, u *url.URL) bool {
	dest := r.Header.Get("Sec-Fetch-Dest")
	return r.Method == http.MethodGet && (dest == "document" || dest == "" && strings.HasPrefix(r.Header.Get("Accept"), "text/html")) && !outRE.MatchString(u.Path)
}
